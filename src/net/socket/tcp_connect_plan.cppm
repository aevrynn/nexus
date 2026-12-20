export module net.tcp_connect:plan;
import std;
export import net.happy_eyeballs;
export import platform.socket_options;
import platform.network_state;
import platform.network_selection;
import capy;
import corosio;

export namespace net {
    [[nodiscard]] inline auto select_default_egress_interface(platform::network::Snapshot const& snapshot, bool ipv6) noexcept -> std::uint32_t {
        return platform::network::select_default_egress_interface(snapshot, ipv6);
    }

    namespace detail {
        [[nodiscard]] auto interface_name_to_index(std::string_view name) noexcept -> std::uint32_t;
        template<class Endpoint>
        [[nodiscard]] inline auto is_loopback_endpoint(Endpoint const& ep) noexcept -> bool {
            if (ep.is_v6()) return ep.address().to_v6().is_loopback();
            return ep.address().to_v4().to_bytes()[0] == 127;
        }

        [[nodiscard]] inline auto cached_network_snapshot() noexcept
            -> std::shared_ptr<platform::network::Snapshot const> {
            struct SnapshotCache {
                std::mutex mu; std::condition_variable_any cv;
                std::shared_ptr<platform::network::Snapshot const> snap;
                std::atomic<std::int64_t> last_req_ms{std::chrono::duration_cast<std::chrono::milliseconds>(
                    platform::network::Clock::now().time_since_epoch()).count()};
                bool dirty = true;
                std::jthread worker; // Declared last: stops and joins before mu/cv/snap destruction.
                SnapshotCache() : worker([this](std::stop_token st) {
                    platform::network::Monitor mon(false);
                    while (!st.stop_requested()) {
                        { std::unique_lock lk(mu); cv.wait(lk, st, [this] { return dirty; }); if (st.stop_requested()) break; dirty = false; }
                        try {
                            auto const now = platform::network::Clock::now();
                            if (!mon.started()) (void)mon.start(now + std::chrono::milliseconds(20));
                            else (void)mon.poll(now + std::chrono::milliseconds(5));
                            if (auto live = mon.get()) { std::lock_guard lk(mu); snap = std::move(live); }
                        } catch (...) {}
                    }
                    mon.stop();
                }) {}
                auto get() noexcept -> std::shared_ptr<platform::network::Snapshot const> {
                    auto const now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        platform::network::Clock::now().time_since_epoch()).count();
                    auto prev = last_req_ms.load(std::memory_order_relaxed);
                    bool const trigger = (now_ms - prev >= 2000) &&
                        last_req_ms.compare_exchange_strong(prev, now_ms, std::memory_order_relaxed);
                    std::shared_ptr<platform::network::Snapshot const> out;
                    { std::lock_guard lk(mu); out = snap; if (trigger) dirty = true; }
                    if (trigger) cv.notify_one();
                    return out;
                }
            };
            try { static SnapshotCache cache; return cache.get(); } catch (...) { return {}; }
        }
    }

    [[nodiscard]] inline auto auto_detect_default_interface(bool ipv6) noexcept -> std::uint32_t {
        if (auto snap = detail::cached_network_snapshot())
            return platform::network::select_default_egress_interface(*snap, ipv6);
        return 0;
    }

    template<class Endpoint>
    [[nodiscard]] inline auto apply_link_local_scope(Endpoint endpoint, platform::TcpSocketOptions const& options) noexcept -> Endpoint {
        if (!endpoint.is_v6()) return endpoint;
        auto ip = endpoint.address().to_v6(); auto bytes = ip.to_bytes();
        if (ip.scope_id() != 0 || bytes[0] != 0xfe || (bytes[1] & 0xc0u) != 0x80u) return endpoint;
        std::uint32_t scope = options.binding.interface_index;
        auto name = options.binding.interface_name();
        if (!scope && !name.empty() && name.size() < 16) scope = detail::interface_name_to_index(name);
        if (!scope && options.binding.auto_detect_interface) scope = auto_detect_default_interface(true);
        return scope ? Endpoint(corosio::ipv6_address(bytes, scope), endpoint.port()) : endpoint;
    }

    // The source and deadline stay with the caller. Preparation opens only a
    // physical socket and introduces no protocol-specific connection behavior.
    template<class Socket,class Endpoint>
    [[nodiscard]] auto prepare_tcp_socket(Socket& socket,Endpoint const& endpoint,
        platform::TcpSocketOptions const& options,
        platform::SocketDeadline deadline=platform::SocketDeadline::max()) noexcept -> std::error_code {
        if (!options.configured()) return {};
        if (!options.valid()) return std::make_error_code(std::errc::invalid_argument);
        auto multipath=options.multipath_tcp.value_or(false);
        if (multipath || !options.binding.network_namespace.empty()) {
            auto fd=platform::open_physical_socket(endpoint.is_v6(),false,multipath,options.binding.network_namespace);
            if(!fd)return fd.error();
            if(auto error=socket.assign(*fd)) { platform::close_unadopted_socket(*fd);return error; }
        } else if (auto error=socket.open(endpoint.address().family())) return error;
        bool const auto_bind = options.binding.auto_detect_interface &&
            options.binding.interface_name().empty() && !options.binding.interface_index &&
            !options.binding.network && options.binding.network_namespace.empty() &&
            !detail::is_loopback_endpoint(endpoint);
        if (auto_bind) {
            if (auto idx = auto_detect_default_interface(endpoint.is_v6())) {
                auto effective = options;
                effective.binding.auto_detect_interface = false;
                effective.binding.interface_index = idx;
                auto err = platform::apply_tcp_options(socket.native_handle(), effective, deadline);
                if (err && platform::network::retry_interface_error(err)) {
                    effective.binding.interface_index = 0;
                    err = platform::apply_tcp_options(socket.native_handle(), effective, deadline);
                }
                if (err) return err;
            } else if (auto error = platform::apply_tcp_options(socket.native_handle(), options, deadline)) {
                return error;
            }
        } else if (auto error=platform::apply_tcp_options(socket.native_handle(),options,deadline)) {
            return error;
        }
        platform::tune_tcp_low_latency(socket.native_handle());
        if (endpoint.is_v4() && options.binding.inet4_bind_address) {
            auto source = platform::network::bind_source<4>(&options.binding);
            return source ? socket.bind(Endpoint(corosio::ipv4_address(*source),0)) : source.error();
        }
        if (endpoint.is_v6() && options.binding.inet6_bind_address) {
            auto source = platform::network::bind_source<16>(&options.binding);
            return source ? socket.bind(Endpoint(corosio::ipv6_address(*source),0)) : source.error();
        }
        return {};
    }

    namespace detail {
        struct PlannedInterface {
            std::uint32_t index = 0; std::uint8_t tier = 0, order = 0;
            bool supports_v4 = false, supports_v6 = false, all_degraded = false;
        };

        struct InterfacePlan {
            containers::inplace_vector<PlannedInterface, 16> entries;
            std::chrono::milliseconds fallback_delay{};
            bool parallel_fallback = false, hybrid_race = false, allow_unbound_fallback = false;
            std::shared_ptr<platform::network::FallbackMemory> fallback_memory;
        };

        inline auto merge_candidates(InterfacePlan& plan, platform::network::InterfaceCandidates cands, bool ipv6) -> void {
            if (!plan.fallback_memory && cands.fallback_memory) plan.fallback_memory = std::move(cands.fallback_memory);
            if (plan.fallback_delay.count() == 0) plan.fallback_delay = cands.fallback_delay;
            plan.parallel_fallback = plan.parallel_fallback || cands.parallel_fallback;
            plan.hybrid_race = plan.hybrid_race || cands.hybrid_race;
            for (std::size_t i = 0; i < cands.indices.size(); ++i) {
                auto const idx = cands.indices[i];
                auto const tier = i < cands.tiers.size() ? cands.tiers[i] : static_cast<std::uint8_t>(i);
                auto it = std::ranges::find(plan.entries, idx, [](auto const& x) noexcept { return x.index; });
                if (it == plan.entries.end()) {
                    if (plan.entries.size() < plan.entries.capacity())
                        plan.entries.push_back({idx, tier, static_cast<std::uint8_t>(plan.entries.size()), !ipv6, ipv6, false});
                } else {
                    it->tier = std::min(it->tier, tier);
                    if (ipv6) it->supports_v6 = true; else it->supports_v4 = true;
                }
            }
        }

        [[nodiscard]] inline auto plan_tcp_interfaces(platform::TcpSocketOptions const& options,
            bool has_v4,bool has_v6,std::int64_t now_ms) -> InterfacePlan {
            InterfacePlan plan{};
            auto finalize = [&]() -> InterfacePlan {
                if (plan.parallel_fallback && plan.fallback_memory && plan.entries.size() >= 2) {
                    for (auto& entry : plan.entries) {
                        bool const v4_bad = !entry.supports_v4 || plan.fallback_memory->is_degraded(entry.index, now_ms, false);
                        bool const v6_bad = !entry.supports_v6 || plan.fallback_memory->is_degraded(entry.index, now_ms, true);
                        entry.all_degraded = (entry.supports_v4 || entry.supports_v6) && v4_bad && v6_bad;
                    }
                }
                std::ranges::stable_sort(plan.entries, [](PlannedInterface const& a, PlannedInterface const& b) noexcept {
                    return std::tie(a.all_degraded, a.tier, a.order) < std::tie(b.all_degraded, b.tier, b.order);
                });
                return plan;
            };
            if (options.binding.network) {
                if (has_v4) merge_candidates(plan, (*options.binding.network)(false), false);
                if (has_v6) merge_candidates(plan, (*options.binding.network)(true), true);
                plan.allow_unbound_fallback = plan.parallel_fallback;
                return finalize();
            }
            bool const implicit_iface = options.binding.interface_name().empty() && !options.binding.interface_index &&
                options.binding.network_namespace.empty();
            if (implicit_iface && options.binding.network_strategy) {
                if (auto snap = cached_network_snapshot()) {
                    platform::network::Policy pol{*options.binding.network_strategy,
                        options.binding.network_type.value_or(platform::network::Type::ethernet), std::nullopt, {},
                        *options.binding.network_strategy == platform::network::Strategy::hybrid
                            ? std::chrono::milliseconds(0) : std::chrono::milliseconds(300)};
                    if (has_v4) merge_candidates(plan, platform::network::select_interfaces(*snap, pol, false), false);
                    if (has_v6) merge_candidates(plan, platform::network::select_interfaces(*snap, pol, true), true);
                    if (!plan.entries.empty()) { plan.allow_unbound_fallback = true; return finalize(); }
                }
            }
            if (implicit_iface && options.binding.auto_detect_interface) {
                if (auto snap = cached_network_snapshot()) {
                    auto add_auto = [&](bool ipv6) {
                        if (auto idx = platform::network::select_default_egress_interface(*snap, ipv6)) {
                            platform::network::InterfaceCandidates c{};
                            c.indices.push_back(idx); c.tiers.push_back(0); c.parallel_fallback = true;
                            merge_candidates(plan, std::move(c), ipv6);
                        }
                    };
                    if (has_v4) add_auto(false); if (has_v6) add_auto(true);
                    if (!plan.entries.empty()) { plan.allow_unbound_fallback = true; return finalize(); }
                }
            }
            plan.entries.push_back({0, 0, 0, has_v4, has_v6, false});
            return plan;
        }

        [[nodiscard]] inline auto plan_tcp_interfaces(platform::TcpSocketOptions const& options, bool has_v4, bool has_v6) -> InterfacePlan {
            return plan_tcp_interfaces(options, has_v4, has_v6, std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
        }
        [[nodiscard]] inline auto tcp_planned_deadline(platform::SocketDeadline deadline, InterfacePlan const& plan, bool has_later_iface, bool has_later_ep, bool dual_stack, bool has_deferred) -> platform::SocketDeadline {
            auto stop = deadline; auto const now = std::chrono::steady_clock::now();
            if (has_later_iface || has_deferred) stop = std::min(stop, now + (plan.fallback_delay.count() > 0 ? plan.fallback_delay : kHappyEyeballsFallbackDelay));
            if (dual_stack && has_later_ep) stop = std::min(stop, now + kHappyEyeballsFallbackDelay);
            return stop;
        }
        [[nodiscard]] inline auto tcp_interface_options(platform::TcpSocketOptions const& options, std::uint32_t index, platform::TcpSocketOptions& selected) -> platform::TcpSocketOptions const& {
            if (!options.binding.network && !options.binding.auto_detect_interface && !options.binding.network_strategy) return options;
            selected = options; selected.binding.network.reset(); selected.binding.auto_detect_interface = false;
            selected.binding.network_strategy.reset(); selected.binding.network_type.reset(); selected.binding.interface_index = index;
            return selected;
        }
    }
}
