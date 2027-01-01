export module net.tcp_connect;
import std;
export import :attempts;
import platform.network_state;
import platform.network_selection;
import capy;
import corosio;
import functional;

export namespace net {
    // Layered dials retain their cursor only through connection establishment.
    // A numeric peer can be exhausted without ever filling the vector.
    struct DialCandidates {
        std::vector<corosio::endpoint> endpoints;
        std::size_t next = 0;
        bool resolved = false;
    };

    using EndpointCondition = functional::function_ref<bool(std::error_code const&, corosio::endpoint const&)>;
    namespace detail {
        constexpr auto accept_endpoint(std::error_code const&, corosio::endpoint const&) noexcept -> bool { return true; }

        // Keep one racing batch inline, with full-size spill storage for
        // longer candidate lists. Both arrays are filled before each read.
        template<class T, std::size_t N>
        struct CandidateScratch {
            std::array<T,N> local;
            std::unique_ptr<T[]> extra;
            auto prepare(std::size_t count) -> T* {
                if (count <= N) return local.data();
                extra = std::make_unique_for_overwrite<T[]>(count);
                return extra.get();
            }
        };

        // Iterates interfaces (tier 0 before fallback tiers) and compatible endpoints with true RFC 8305
        // parallel staggered Happy Eyeballs, lazy condition admission, per-family degradation memory,
        // hybrid racing, and EPERM recovery.
        template<class Socket,std::ranges::input_range Range,class Condition>
        auto connect_prepared(Socket& socket,Range endpoints,Condition condition,
            platform::TcpSocketOptions const& options,bool& preparation_failed,platform::SocketDeadline deadline,
            std::uint32_t* connected_interface)
            -> capy::task<capy::results<typename Socket::endpoint_type>> {
            using Endpoint=typename Socket::endpoint_type;
            // The frame owns the supplied range. Borrowed ranges must stay
            // valid until completion, as on the unconfigured connect path.
            std::vector<Endpoint> storage;
            std::span<Endpoint const> ordered;
            if constexpr (std::constructible_from<std::span<Endpoint const>,Range&>) {
                ordered=std::span<Endpoint const>(endpoints);
            } else {
                for (auto&& item : endpoints) storage.emplace_back(item);
                ordered=storage;
            }
            auto is_v6=[](Endpoint const& ep) noexcept { return ep.is_v6(); };
            auto const [has_v4,has_v6,reorder]=address_family_order(ordered,is_v6);
            bool const dual_stack=has_v4 && has_v6;
            if (reorder) {
                storage=interleave_happy_eyeballs(ordered,is_v6,ordered.front().is_v6());
                ordered=storage;
            }
            auto now_ms = []() noexcept {
                return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
            };
            auto const plan_start_ms = now_ms();
            auto plan = plan_tcp_interfaces(options, has_v4, has_v6, plan_start_ms);
            std::error_code last;
            constexpr auto batch_size=StaggeredRacer<Socket,Endpoint>::kMaxRacers;
            CandidateScratch<bool,batch_size> admission;
            auto* admitted=admission.prepare(ordered.size());
            std::size_t checked=0;
            auto admit = [&](std::size_t idx) -> bool {
                while (checked <= idx) {
                    admitted[checked] = condition(std::as_const(last), ordered[checked]);
                    ++checked;
                }
                return admitted[idx];
            };
            if (plan.entries.empty()) {
                for (std::size_t i = 0; i < ordered.size(); ++i)
                    if (admit(i)) last = std::make_error_code(std::errc::network_unreachable);
                if (!last) last = std::make_error_code(std::errc::no_such_device_or_address);
                co_return {last, Endpoint{}};
            }
            auto compatible = [](PlannedInterface const& iface, Endpoint const& ep) noexcept {
                return ep.is_v6() ? iface.supports_v6 : iface.supports_v4;
            };
            bool saw_bound_attempt = false, all_bound_eperm = true;
            ConnectAttempts<Socket> attempts{socket, options, plan, deadline, preparation_failed,
                saw_bound_attempt, all_bound_eperm, last, connected_interface};
            containers::inplace_vector<std::pair<std::size_t, std::size_t>, batch_size> raced_pairs;
            if (plan.hybrid_race && plan.entries.size() >= 2) {
                containers::inplace_vector<std::pair<PlannedInterface, Endpoint>, batch_size> racers;
                for (std::size_t ii = 0; ii < plan.entries.size() && racers.size() < racers.capacity(); ++ii) {
                    for (std::size_t ep_idx = 0; ep_idx < ordered.size(); ++ep_idx) {
                        if (!compatible(plan.entries[ii], ordered[ep_idx]) || !admit(ep_idx)) continue;
                        racers.emplace_back(plan.entries[ii], ordered[ep_idx]);
                        if constexpr (requires { Socket(socket.context()); }) raced_pairs.emplace_back(ii, ep_idx);
                        break;
                    }
                }
                if (racers.size() >= 2) {
                    RaceFailureSummary hybrid_summary{};
                    auto const race_span = std::span<std::pair<PlannedInterface, Endpoint> const>(racers.data(), racers.size());
                    if (auto done = co_await attempts.race(race_span,
                            plan.fallback_delay, deadline, false, hybrid_summary))
                        co_return std::move(*done);
                } else { raced_pairs.clear(); }
            }
            std::vector<std::pair<std::size_t, std::size_t>> deferred;
            CandidateScratch<std::size_t,batch_size> active;
            auto* indices=active.prepare(ordered.size());
            auto const stagger = plan.fallback_delay.count() > 0 ? plan.fallback_delay : kHappyEyeballsFallbackDelay;
            for (std::size_t iface_idx = 0; iface_idx < plan.entries.size(); ++iface_idx) {
                auto const& iface = plan.entries[iface_idx];
                bool const has_later_iface = iface_idx + 1 < plan.entries.size();
                RaceFailureSummary iface_summary{};
                auto is_ep_degraded = [&](Endpoint const& ep) noexcept {
                    return plan.parallel_fallback && plan.fallback_memory && iface.index != 0 &&
                        plan.fallback_memory->is_degraded(iface.index, plan_start_ms, ep.is_v6());
                };
                std::size_t active_count=0;
                for (std::size_t ep_idx = 0; ep_idx < ordered.size(); ++ep_idx) {
                    if (std::ranges::contains(raced_pairs, std::pair{iface_idx, ep_idx})) continue;
                    auto const& ep = ordered[ep_idx];
                    if (!compatible(iface, ep)) continue;
                    if (is_ep_degraded(ep)) { deferred.emplace_back(iface_idx, ep_idx); continue; }
                    if (!admit(ep_idx)) continue;
                    indices[active_count++]=ep_idx;
                }
                bool const can_parallel = requires { Socket(socket.context()); };
                if (can_parallel && active_count >= 2) {
                    for (std::size_t base = 0; base < active_count; base += batch_size) {
                        containers::inplace_vector<std::pair<PlannedInterface, Endpoint>, batch_size> batch;
                        auto const end = std::min(active_count, base + batch_size);
                        for (std::size_t k = base; k < end; ++k) batch.emplace_back(iface, ordered[indices[k]]);
                        auto const batch_deadline = (has_later_iface || !deferred.empty() || end < active_count)
                            ? std::min(deadline, std::chrono::steady_clock::now() +
                                stagger * static_cast<long long>(batch.size()))
                            : deadline;
                        if (batch.size() >= 2) {
                            auto const span = std::span<std::pair<PlannedInterface, Endpoint> const>(batch.data(), batch.size());
                            if (auto done = co_await attempts.race(span, stagger,
                                    batch_deadline, false, iface_summary)) {
                                auto [done_ec, done_ep] = std::move(*done);
                                if (!done_ec && plan.parallel_fallback && plan.fallback_memory && iface.index != 0) {
                                    auto const ts = now_ms();
                                    if (done_ep.is_v6() && iface_summary.failed_v4 && iface_summary.non_eperm_v4)
                                        plan.fallback_memory->mark_failed(iface.index, ts, false);
                                    if (!done_ep.is_v6() && iface_summary.failed_v6 && iface_summary.non_eperm_v6)
                                        plan.fallback_memory->mark_failed(iface.index, ts, true);
                                }
                                if (done_ec != std::errc::timed_out || batch_deadline == deadline)
                                    co_return {done_ec, std::move(done_ep)};
                                last = done_ec;
                            }
                        } else if (auto done = co_await attempts.single(iface, ordered[indices[base]], batch_deadline, false)) {
                            co_return std::move(*done);
                        }
                    }
                } else {
                    for (std::size_t k = 0; k < active_count; ++k) {
                        auto const ep_idx = indices[k];
                        auto const& ep = ordered[ep_idx];
                        auto stop = tcp_planned_deadline(deadline, plan, has_later_iface, k + 1 < active_count,
                            dual_stack, !deferred.empty());
                        if (auto done = co_await attempts.single(iface, ordered[ep_idx], stop, false)) {
                            auto [done_ec, done_ep] = std::move(*done);
                            if (!done_ec && plan.parallel_fallback && plan.fallback_memory && iface.index != 0) {
                                auto const ts = now_ms();
                                if (ep.is_v6() && iface_summary.failed_v4 && iface_summary.non_eperm_v4)
                                    plan.fallback_memory->mark_failed(iface.index, ts, false);
                                if (!ep.is_v6() && iface_summary.failed_v6 && iface_summary.non_eperm_v6)
                                    plan.fallback_memory->mark_failed(iface.index, ts, true);
                            }
                            co_return {done_ec, std::move(done_ep)};
                        }
                        if (ep.is_v6()) {
                            iface_summary.failed_v6 = true;
                            if (last != std::errc::operation_not_permitted) iface_summary.non_eperm_v6 = true;
                        } else {
                            iface_summary.failed_v4 = true;
                            if (last != std::errc::operation_not_permitted) iface_summary.non_eperm_v4 = true;
                        }
                    }
                }
                if (plan.parallel_fallback && plan.fallback_memory && iface.index != 0 && plan.entries.size() > 1) {
                    auto const ts = now_ms();
                    if (iface_summary.failed_v4 && iface_summary.non_eperm_v4) plan.fallback_memory->mark_failed(iface.index, ts, false);
                    if (iface_summary.failed_v6 && iface_summary.non_eperm_v6) plan.fallback_memory->mark_failed(iface.index, ts, true);
                }
            }
            for (std::size_t d = 0; d < deferred.size(); ++d) {
                auto [iface_idx, ep_idx] = deferred[d];
                if (!admit(ep_idx)) continue;
                auto const& iface = plan.entries[iface_idx];
                auto stop = (d + 1 < deferred.size()) ? std::min(deadline, std::chrono::steady_clock::now() + stagger) : deadline;
                if (auto done = co_await attempts.single(iface, ordered[ep_idx], stop, false)) co_return std::move(*done);
            }
            if (plan.allow_unbound_fallback && saw_bound_attempt && all_bound_eperm) {
                PlannedInterface unbound{};
                // Reuse the admission decisions and scratch indices. A failed
                // race has already tried its batch; never redial it serially.
                std::size_t count = 0;
                for (std::size_t i = 0; i < ordered.size(); ++i)
                    if (admit(i)) indices[count++] = i;
                std::size_t next = 0;
                if constexpr (requires { Socket(socket.context()); }) {
                    while (count - next > 1) {
                        containers::inplace_vector<std::pair<PlannedInterface, Endpoint>, batch_size> batch;
                        auto const end = std::min(count, next + batch_size);
                        for (; next < end; ++next) batch.emplace_back(unbound, ordered[indices[next]]);
                        auto const stop = next == count ? deadline : std::min(deadline,
                            std::chrono::steady_clock::now() + kHappyEyeballsFallbackDelay * static_cast<long long>(batch.size()));
                        RaceFailureSummary summary{};
                        if (auto done = co_await attempts.race({batch.data(), batch.size()},
                                kHappyEyeballsFallbackDelay, stop, true, summary)) {
                            if (std::get<0>(*done) != std::errc::timed_out || stop == deadline)
                                co_return std::move(*done);
                            last = std::get<0>(*done);
                        }
                    }
                }
                for (; next < count; ++next) {
                    auto stop = (dual_stack && next + 1 < count)
                        ? std::min(deadline, std::chrono::steady_clock::now() + kHappyEyeballsFallbackDelay) : deadline;
                    if (auto done = co_await attempts.single(unbound, ordered[indices[next]], stop, true)) co_return std::move(*done);
                }
            }
            if (!last) {
                for (std::size_t i = 0; i < ordered.size(); ++i)
                    if (admit(i)) { last = std::make_error_code(std::errc::network_unreachable); break; }
            }
            if (!last) last = std::make_error_code(std::errc::no_such_device_or_address);
            co_return {last, Endpoint{}};
        }
        template<class Socket,std::ranges::input_range Range,class Condition>
        auto connect_unconfigured_nodelay(Socket& socket,Range endpoints,Condition condition)
            -> capy::task<capy::results<typename Socket::endpoint_type>> {
            auto [ec, ep]=co_await corosio::connect(socket,std::move(endpoints),std::move(condition));
            if (!ec) platform::tune_tcp_low_latency(socket.native_handle());
            co_return {ec, std::move(ep)};
        }
    }

    // Returning the selected task directly retains one range-connect frame.
    template<class Socket,std::ranges::input_range Range,class Condition>
    auto connect_tcp_candidates(Socket& socket,Range endpoints,Condition condition,
        platform::TcpSocketOptions const& options,bool& preparation_failed,
        platform::SocketDeadline deadline=platform::SocketDeadline::max(),std::uint32_t* connected_interface=nullptr)
        -> capy::task<capy::results<typename Socket::endpoint_type>> {
        if (connected_interface) *connected_interface=0;
        if (!options.configured()) {
            bool multi_candidate = false;
            if constexpr (std::ranges::sized_range<Range>) {
                multi_candidate=std::ranges::size(endpoints)>=2;
            } else if constexpr (std::ranges::forward_range<Range>) {
                std::size_t count = 0;
                for (auto const& _ : endpoints) {
                    if (++count >= 2) { multi_candidate = true; break; }
                }
            }
            if (!multi_candidate) return detail::connect_unconfigured_nodelay(socket,std::move(endpoints),std::move(condition));
        }
        return detail::connect_prepared(socket,std::move(endpoints),std::move(condition),options,preparation_failed,deadline,connected_interface);
    }

    // Both the list and any stateful predicate are borrowed until completion.
    // All real sockets share one racing loop. Admission is evaluated at most
    // once per candidate, before attempting any connections to that address.
    auto connect_tcp_endpoints(corosio::tcp_socket& socket,std::span<corosio::endpoint const> endpoints,
        platform::TcpSocketOptions const& options,bool& preparation_failed,platform::SocketDeadline deadline,
        std::uint32_t* connected_interface=nullptr,EndpointCondition condition=&detail::accept_endpoint) {
        return connect_tcp_candidates(socket,endpoints,condition,options,preparation_failed,deadline,connected_interface);
    }
}
