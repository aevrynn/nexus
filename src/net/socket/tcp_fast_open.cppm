export module net.tcp_fast_open;
import std;
import net.tcp_connect;
import capy;
import corosio;

export namespace net {
    namespace tfo_detail {
        struct FastOpenSendOutcome {
            std::error_code error;
            std::size_t accepted = 0;
            bool unsupported = false;
        };
        [[nodiscard]] auto send_fast_open(std::uintptr_t handle, corosio::endpoint const& endpoint,
                                          std::span<std::uint8_t const> payload) noexcept -> FastOpenSendOutcome;
        [[nodiscard]] auto finish_fast_open(std::uintptr_t handle) noexcept -> std::error_code;
    }

    // The accepted byte count is meaningful even on error: once the kernel
    // accepts data, retrying it on another connection can duplicate it.
    struct FastOpenResult {std::error_code error;std::size_t accepted=0;bool unsupported=false,preparation_failed=false;};

    // Single candidate. The caller retains socket and payload until return,
    // closes the socket on error, and sends only the unaccepted suffix on
    // success. An empty first write performs an ordinary connection.
    [[nodiscard]] auto tcp_fast_open_first_write(corosio::tcp_socket& socket,
        corosio::endpoint endpoint,std::span<std::uint8_t const> payload,
        std::chrono::steady_clock::time_point deadline,platform::TcpSocketOptions const& options={})
        -> capy::task<FastOpenResult> {
        using Clock=std::chrono::steady_clock;
        auto stop=co_await capy::this_coro::stop_token;
        if(stop.stop_requested())co_return FastOpenResult{std::make_error_code(std::errc::operation_canceled)};
        if(Clock::now()>=deadline)co_return FastOpenResult{std::make_error_code(std::errc::timed_out)};
        if(socket.is_open())co_return FastOpenResult{std::make_error_code(std::errc::already_connected)};
        endpoint=apply_link_local_scope(endpoint,options);
        if(auto error=(options.binding.protect_path.empty() ? prepare_tcp_socket(socket,endpoint,options,deadline) :
            co_await prepare_protected_tcp(socket,endpoint,options,deadline)))co_return FastOpenResult{error,0,false,true};
        if(!socket.is_open()) {
            if(auto error=socket.open(endpoint.address().family()))co_return FastOpenResult{error,0,false,true};
            platform::tune_tcp_low_latency(socket.native_handle());
        }
        if(payload.empty()) {
            auto [error]=co_await corosio::timeout(socket.connect(endpoint),deadline);
            if(!error && Clock::now()>=deadline)error=std::make_error_code(std::errc::timed_out);
            co_return FastOpenResult{error};
        }
        if(stop.stop_requested())co_return FastOpenResult{std::make_error_code(std::errc::operation_canceled)};
        if(Clock::now()>=deadline)co_return FastOpenResult{std::make_error_code(std::errc::timed_out)};
        auto sent=tfo_detail::send_fast_open(platform::to_socket_handle(socket.native_handle()),endpoint,payload);
        if(sent.error)co_return FastOpenResult{sent.error,sent.accepted,sent.unsupported};
        auto [wait_error]=co_await corosio::timeout(socket.wait(corosio::wait_type::write),deadline);
        if(wait_error)co_return FastOpenResult{wait_error,sent.accepted};
        if(Clock::now()>=deadline)co_return FastOpenResult{std::make_error_code(std::errc::timed_out),sent.accepted};
        co_return FastOpenResult{tfo_detail::finish_fast_open(platform::to_socket_handle(socket.native_handle())),sent.accepted};
    }

    struct FastOpenCandidatesResult {
        FastOpenResult result;
        corosio::endpoint endpoint;
        bool preparation_failed=false;
        std::uint32_t interface_index=0;
    };

    namespace tfo_detail {
        using Clock = std::chrono::steady_clock;
        using Endpoints = std::span<corosio::endpoint const>;
        using Admission = detail::CandidateScratch<bool,
            detail::StaggeredRacer<corosio::tcp_socket, corosio::endpoint>::kMaxRacers>;

        // The caller supplies endpoint order. Remember each family's last
        // position so deadline selection never scans the remaining suffix.
        struct Families {
            std::size_t v4_end = 0, v6_end = 0;
            explicit Families(Endpoints endpoints) noexcept {
                for (std::size_t i = 0; i < endpoints.size(); ++i)
                    (endpoints[i].is_v6() ? v6_end : v4_end) = i + 1;
            }
            auto dual_stack() const noexcept -> bool { return v4_end && v6_end; }
        };

        [[nodiscard]] auto now_ms() noexcept -> std::int64_t {
            return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
        }

        // The range and admission predicate stay in the caller's frame. One
        // implementation owns interface sequencing for every predicate type.
        class Attempts {
            enum class Stage { primary, deferred, unbound, done };
            corosio::tcp_socket& socket;
            Endpoints endpoints;
            std::span<std::uint8_t const> payload;
            Clock::time_point deadline;
            platform::TcpSocketOptions const& options;
            Families families;
            std::int64_t start_ms;
            detail::InterfacePlan plan;
            std::vector<std::pair<std::size_t, std::size_t>> deferred;
            Stage stage = Stage::primary;
            std::size_t iface_index = 0, cursor = 0;
            bool failed_v4 = false, failed_v6 = false;
            bool saw_bound_attempt = false, all_bound_eperm = true;

            auto tracks_family(std::uint32_t index) const noexcept -> bool {
                return plan.parallel_fallback && plan.fallback_memory && index != 0;
            }
            auto degraded(std::uint32_t index, bool v6) const noexcept -> bool {
                return tracks_family(index) && plan.fallback_memory->is_degraded(index, start_ms, v6);
            }
            auto record_failures(std::uint32_t index, bool v4, bool v6) const noexcept -> void {
                if (!(v4 || v6) || !tracks_family(index)) return;
                auto const ts = now_ms();
                if (v4) plan.fallback_memory->mark_failed(index, ts, false);
                if (v6) plan.fallback_memory->mark_failed(index, ts, true);
            }
            auto attempt_deadline(std::size_t i) const noexcept -> Clock::time_point {
                if (stage == Stage::unbound)
                    return (families.dual_stack() && i + 1 < endpoints.size())
                        ? std::min(deadline, Clock::now() + kHappyEyeballsFallbackDelay) : deadline;
                if (stage == Stage::deferred)
                    return cursor < deferred.size() ? std::min(deadline, Clock::now() +
                        (plan.fallback_delay.count() > 0 ? plan.fallback_delay : kHappyEyeballsFallbackDelay)) : deadline;
                auto const& iface = plan.entries[iface_index];
                bool later = false, pending = !deferred.empty();
                if (iface.supports_v4 && i + 1 < families.v4_end)
                    (degraded(iface.index, false) ? pending : later) = true;
                if (iface.supports_v6 && i + 1 < families.v6_end)
                    (degraded(iface.index, true) ? pending : later) = true;
                return detail::tcp_planned_deadline(deadline, plan, iface_index + 1 < plan.entries.size(),
                    later, families.dual_stack(), pending);
            }

        public:
            std::error_code last;
            auto has_interfaces() const noexcept -> bool { return !plan.entries.empty(); }
            Attempts(corosio::tcp_socket& s, Endpoints eps, std::span<std::uint8_t const> first,
                Clock::time_point limit, platform::TcpSocketOptions const& opts)
                : socket(s), endpoints(eps), payload(first), deadline(limit), options(opts), families(eps),
                  start_ms(now_ms()), plan(detail::plan_tcp_interfaces(options, families.v4_end != 0, families.v6_end != 0, start_ms)) {}

            auto next() -> std::optional<std::size_t> {
                while (stage == Stage::primary && iface_index < plan.entries.size()) {
                    auto const& iface = plan.entries[iface_index];
                    while (cursor < endpoints.size()) {
                        auto const i = cursor++;
                        bool const v6 = endpoints[i].is_v6();
                        if (!(v6 ? iface.supports_v6 : iface.supports_v4)) continue;
                        if (!degraded(iface.index, v6)) return i;
                        deferred.emplace_back(iface_index, i);
                    }
                    if (plan.entries.size() > 1) record_failures(iface.index, failed_v4, failed_v6);
                    failed_v4 = failed_v6 = false;
                    ++iface_index;
                    cursor = 0;
                }
                if (stage == Stage::primary) stage = Stage::deferred;
                if (stage == Stage::deferred) {
                    if (cursor < deferred.size()) {
                        auto [iface, i] = deferred[cursor++];
                        iface_index = iface;
                        return i;
                    }
                    stage = options.binding.network && plan.parallel_fallback && saw_bound_attempt && all_bound_eperm
                        ? Stage::unbound : Stage::done;
                    cursor = 0;
                }
                if (stage == Stage::unbound && cursor < endpoints.size()) return cursor++;
                return {};
            }

            auto attempt(std::size_t i) -> capy::task<std::optional<FastOpenCandidatesResult>>;
        };

        auto Attempts::attempt(std::size_t i) -> capy::task<std::optional<FastOpenCandidatesResult>> {
            if (Clock::now() >= deadline)
                co_return FastOpenCandidatesResult{{std::make_error_code(std::errc::timed_out)}, {}};
            auto const stop = attempt_deadline(i);
            bool const unbound = stage == Stage::unbound;
            auto const index = unbound ? std::uint32_t{0} : plan.entries[iface_index].index;
            auto const& endpoint = endpoints[i];
            if (socket.is_open()) socket.close();
            platform::TcpSocketOptions selected;
            auto const& settings = detail::tcp_interface_options(options, index, selected);
            bool const bound = options.binding.network && index != 0;
            if (bound) saw_bound_attempt = true;
            auto result = co_await tcp_fast_open_first_write(socket, endpoint, payload, stop, settings);
            if (result.unsupported && !result.accepted) {
                socket.close();
                result = co_await tcp_fast_open_first_write(socket, endpoint, {}, stop, settings);
            }
            if (!result.error) {
                if (plan.fallback_memory && index != 0) plan.fallback_memory->mark_healthy(index, endpoint.is_v6());
                if (stage == Stage::primary)
                    record_failures(index, endpoint.is_v6() && failed_v4, !endpoint.is_v6() && failed_v6);
                co_return FastOpenCandidatesResult{result, endpoint, false, settings.binding.interface_index};
            }
            socket.close();
            bool const retry_prep = result.preparation_failed && !unbound && options.binding.network &&
                platform::network::retry_interface_error(result.error);
            if (result.accepted || (result.preparation_failed && !retry_prep) || result.error == capy::cond::canceled ||
                ((capy::is_timeout(result.error) || result.error == std::errc::timed_out) && stop == deadline))
                co_return FastOpenCandidatesResult{result, endpoint, result.preparation_failed};
            if (result.error != std::errc::operation_not_permitted) {
                if (bound) all_bound_eperm = false;
                if (stage == Stage::primary) (endpoint.is_v6() ? failed_v6 : failed_v4) = true;
            }
            last = result.error;
            co_return std::nullopt;
        }
    }

    // Retry only while no first-write bytes have been accepted. The caller
    // owns borrowed ranges and payload until completion and writes the suffix.
    template<std::ranges::input_range Range,class Condition>
    [[nodiscard]] auto tcp_fast_open_candidates(corosio::tcp_socket& socket,Range endpoints,Condition condition,
        std::span<std::uint8_t const> payload,std::chrono::steady_clock::time_point deadline,
        platform::TcpSocketOptions const& options={}) -> capy::task<FastOpenCandidatesResult> {
        std::vector<corosio::endpoint> storage;
        tfo_detail::Endpoints ordered;
        if constexpr (std::constructible_from<tfo_detail::Endpoints, Range&>) {
            ordered = tfo_detail::Endpoints(endpoints);
        } else {
            if constexpr (std::ranges::sized_range<Range>) storage.reserve(std::ranges::size(endpoints));
            for (auto&& item : endpoints) storage.emplace_back(item);
            ordered = storage;
        }
        tfo_detail::Attempts attempts(socket, ordered, payload, deadline, options);
        if (!attempts.has_interfaces()) {
            for (auto const& ep : ordered)
                if (condition(std::as_const(attempts.last), ep))
                    attempts.last = std::make_error_code(std::errc::network_unreachable);
            if (!attempts.last) attempts.last = std::make_error_code(std::errc::no_such_device_or_address);
            co_return FastOpenCandidatesResult{{attempts.last}, {}};
        }
        tfo_detail::Admission admission;
        auto* admitted = admission.prepare(ordered.size());
        std::size_t checked = 0;
        auto admit = [&](std::size_t idx) -> bool {
            while (checked <= idx) {
                admitted[checked] = static_cast<bool>(condition(std::as_const(attempts.last), ordered[checked]));
                ++checked;
            }
            return admitted[idx];
        };
        while (auto i = attempts.next()) {
            if (!admit(*i)) continue;
            if (auto done = co_await attempts.attempt(*i)) co_return std::move(*done);
        }
        if (!attempts.last) {
            for (std::size_t i = 0; i < ordered.size(); ++i)
                if (admit(i)) { attempts.last = std::make_error_code(std::errc::network_unreachable); break; }
        }
        if (!attempts.last) attempts.last = std::make_error_code(std::errc::no_such_device_or_address);
        co_return FastOpenCandidatesResult{{attempts.last}, {}};
    }
}
