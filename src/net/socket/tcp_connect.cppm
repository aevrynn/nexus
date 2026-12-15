export module net.tcp_connect;
import std;
export import :plan;
import platform.network_state;
import platform.network_selection;
import capy;
import corosio;

export namespace net {
    namespace detail {
        struct RaceFailureSummary {
            bool failed_v4 = false, failed_v6 = false;
            bool non_eperm_v4 = false, non_eperm_v6 = false;
        };

        // True RFC 8305 parallel staggered racer: earlier attempts stay in-flight while later
        // candidates launch after `stagger_delay`, OR immediately when any running attempt fails.
        template<class Socket, class Endpoint>
        struct StaggeredRacer {
            static constexpr std::size_t kMaxRacers = 8;
            Socket& out_socket;
            std::span<std::pair<PlannedInterface, Endpoint> const> racers;
            platform::TcpSocketOptions const& options;
            InterfacePlan const& plan;
            std::chrono::milliseconds stagger_delay;
            platform::SocketDeadline deadline;
            bool unbound;
            bool& preparation_failed;
            bool& saw_bound_attempt;
            bool& all_bound_eperm;
            std::error_code& last;
            std::uint32_t* connected_interface;
            RaceFailureSummary& summary;

            std::size_t count = 0;
            std::array<std::optional<Socket>, kMaxRacers> sockets;
            std::array<capy::async_event, kMaxRacers> start_ev;
            capy::async_event fail_wake;
            std::size_t finished_count = 0;
            std::optional<std::size_t> winner;
            std::optional<std::error_code> fatal_prep;
            std::error_code cancel_ec;

            auto mark_failed_slot(std::uint32_t bind_idx, bool is_v6, std::error_code ec) noexcept -> void {
                bool const dynamic_bind = !unbound && bind_idx != 0 &&
                    (options.binding.network || options.binding.auto_detect_interface || options.binding.network_strategy);
                if (dynamic_bind && ec != std::errc::operation_not_permitted) all_bound_eperm = false;
                if (is_v6) {
                    summary.failed_v6 = true;
                    if (ec != std::errc::operation_not_permitted) summary.non_eperm_v6 = true;
                } else {
                    summary.failed_v4 = true;
                    if (ec != std::errc::operation_not_permitted) summary.non_eperm_v4 = true;
                }
                last = ec;
            }

            auto record_slot_done() noexcept -> void {
                ++finished_count;
                fail_wake.set();
            }

            auto schedule_slots() -> capy::task<capy::results<>> {
                std::size_t next = 1;
                while (!winner && !fatal_prep && next < count) {
                    auto const now = std::chrono::steady_clock::now();
                    if (now >= deadline) break;
                    if (finished_count >= next) {
                        start_ev[next++].set();
                        continue;
                    }
                    auto const wait = std::min(
                        std::chrono::duration_cast<std::chrono::steady_clock::duration>(stagger_delay),
                        deadline - now);
                    fail_wake.clear();
                    if (finished_count >= next) {
                        start_ev[next++].set();
                        continue;
                    }
                    auto [ec] = co_await corosio::timeout(fail_wake.wait(), now + wait);
                    if (winner || fatal_prep) break;
                    if (ec == capy::cond::canceled) {
                        if (!cancel_ec) cancel_ec = ec;
                        break;
                    }
                    start_ev[next++].set();
                }
                for (std::size_t i = next; i < count; ++i) start_ev[i].set();
                co_return capy::results<>{};
            }

            auto run_slot(std::size_t slot) -> capy::task<capy::results<>> {
                if (slot > 0) {
                    auto [we] = co_await start_ev[slot].wait();
                    if (we == capy::cond::canceled) {
                        if (!winner && !fatal_prep && !cancel_ec) cancel_ec = we;
                        co_return capy::results<>{};
                    }
                }
                if (winner || fatal_prep || std::chrono::steady_clock::now() >= deadline) {
                    record_slot_done();
                    co_return capy::results<>{};
                }
                auto const& [iface, ep] = racers[slot];
                sockets[slot].emplace(out_socket.context());
                auto& sock = *sockets[slot];
                auto const bind_idx = (unbound || (!options.binding.network && options.binding.auto_detect_interface &&
                    is_loopback_endpoint(ep))) ? std::uint32_t{0} : iface.index;
                platform::TcpSocketOptions selected;
                auto const& settings = tcp_interface_options(options, bind_idx, selected);
                bool const dynamic_bind = !unbound && bind_idx != 0 &&
                    (options.binding.network || options.binding.auto_detect_interface || options.binding.network_strategy);
                if (dynamic_bind) saw_bound_attempt = true;
                if (settings.configured()) {
                    if (auto err = prepare_tcp_socket(sock, ep, settings, deadline)) {
                        sock.close();
                        if (dynamic_bind && platform::network::retry_interface_error(err)) {
                            mark_failed_slot(bind_idx, ep.is_v6(), err);
                            record_slot_done();
                            co_return capy::results<>{};
                        }
                        if (dynamic_bind && err != std::errc::operation_not_permitted) all_bound_eperm = false;
                        if (!fatal_prep) fatal_prep = err;
                        record_slot_done();
                        co_return capy::results<>{std::make_error_code(std::errc::operation_canceled)};
                    }
                } else if (auto err = sock.open(ep.address().family())) {
                    mark_failed_slot(bind_idx, ep.is_v6(), err);
                    record_slot_done();
                    co_return capy::results<>{};
                }
                auto const dial_ep = apply_link_local_scope(ep, settings);
                auto [ec] = co_await corosio::timeout(sock.connect(dial_ep), deadline);
                if (!ec && !winner) {
                    winner = slot;
                    if (!settings.configured()) platform::tune_tcp_low_latency(sock.native_handle());
                    fail_wake.set();
                    co_return capy::results<>{std::make_error_code(std::errc::operation_canceled)};
                }
                sock.close();
                if (ec == capy::cond::canceled) {
                    if (!winner && !fatal_prep && !cancel_ec) cancel_ec = ec;
                } else if (ec) {
                    mark_failed_slot(bind_idx, ep.is_v6(), ec);
                }
                record_slot_done();
                co_return capy::results<>{};
            }

            auto run() -> capy::task<std::optional<capy::results<Endpoint>>> {
                count = std::min(racers.size(), kMaxRacers);
                if (count < 2) co_return std::nullopt;
                std::vector<capy::task<capy::results<>>> tasks;
                tasks.reserve(count + (stagger_delay.count() > 0 ? 1u : 0u));
                if (stagger_delay.count() <= 0) {
                    for (std::size_t i = 1; i < count; ++i) start_ev[i].set();
                } else {
                    tasks.push_back(schedule_slots());
                }
                for (std::size_t i = 0; i < count; ++i) tasks.push_back(run_slot(i));
                (void)co_await capy::when_all(std::move(tasks));
                if (winner) {
                    auto const slot = *winner;
                    for (std::size_t i = 0; i < count; ++i)
                        if (i != slot && sockets[i] && sockets[i]->is_open()) sockets[i]->close();
                    if (out_socket.is_open()) out_socket.close();
                    out_socket = std::move(*sockets[slot]);
                    auto const& [iface, ep] = racers[slot];
                    auto const bind_idx = (unbound || (!options.binding.network && options.binding.auto_detect_interface &&
                        is_loopback_endpoint(ep))) ? std::uint32_t{0} : iface.index;
                    if (!unbound && plan.fallback_memory && bind_idx != 0)
                        plan.fallback_memory->mark_healthy(bind_idx, ep.is_v6());
                    if (connected_interface) *connected_interface = bind_idx;
                    co_return capy::results<Endpoint>{std::error_code{}, ep};
                }
                for (std::size_t i = 0; i < count; ++i)
                    if (sockets[i] && sockets[i]->is_open()) sockets[i]->close();
                if (fatal_prep) { preparation_failed = true; co_return capy::results<Endpoint>{*fatal_prep, Endpoint{}}; }
                if (cancel_ec) co_return capy::results<Endpoint>{cancel_ec, Endpoint{}};
                if (std::chrono::steady_clock::now() >= deadline)
                    co_return capy::results<Endpoint>{std::make_error_code(std::errc::timed_out), Endpoint{}};
                co_return std::nullopt;
            }
        };

        template<class Socket, class Endpoint>
        auto race_staggered_attempts(Socket& out_socket,
            std::span<std::pair<PlannedInterface, Endpoint> const> racers,
            platform::TcpSocketOptions const& options, InterfacePlan const& plan,
            std::chrono::milliseconds stagger_delay, platform::SocketDeadline deadline, bool unbound,
            bool& preparation_failed, bool& saw_bound_attempt, bool& all_bound_eperm,
            std::error_code& last, std::uint32_t* connected_interface, RaceFailureSummary& summary)
            -> capy::task<std::optional<capy::results<Endpoint>>> {
            if constexpr (!requires { Socket(out_socket.context()); }) {
                co_return std::nullopt;
            } else {
                StaggeredRacer<Socket, Endpoint> racer{
                    out_socket, racers, options, plan, stagger_delay, deadline, unbound,
                    preparation_failed, saw_bound_attempt, all_bound_eperm, last, connected_interface, summary};
                co_return co_await racer.run();
            }
        }

        // Iterates interfaces (tier 0 before fallback tiers) and compatible endpoints with true RFC 8305
        // parallel staggered Happy Eyeballs, lazy condition admission, per-family degradation memory,
        // hybrid racing, and EPERM recovery.
        template<class Socket,std::ranges::input_range Range,class Condition>
        auto connect_prepared(Socket& socket,Range endpoints,Condition condition,
            platform::TcpSocketOptions const& options,bool& preparation_failed,platform::SocketDeadline deadline,
            std::uint32_t* connected_interface)
            -> capy::task<capy::results<typename Socket::endpoint_type>> {
            using Endpoint=typename Socket::endpoint_type;
            std::vector<Endpoint> ordered; bool has_v4 = false, has_v6 = false;
            for (auto&& item : endpoints) { ordered.emplace_back(item); (ordered.back().is_v6() ? has_v6 : has_v4) = true; }
            bool const dual_stack = has_v4 && has_v6;
            if (dual_stack && ordered.size() >= 2) {
                ordered = interleave_happy_eyeballs(
                    std::span<Endpoint const>{ordered},
                    [](Endpoint const& ep) noexcept { return ep.is_v6(); },
                    ordered.front().is_v6());
            }
            auto now_ms = []() noexcept {
                return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
            };
            auto const plan_start_ms = now_ms();
            auto plan = plan_tcp_interfaces(options, has_v4, has_v6, plan_start_ms);
            std::error_code last;
            std::vector<std::int8_t> admitted(ordered.size(), -1); std::size_t checked = 0;
            auto admit = [&](std::size_t idx) -> bool {
                while (checked <= idx) {
                    admitted[checked] = condition(std::as_const(last), std::as_const(ordered[checked])) ? 1 : 0;
                    ++checked;
                }
                return admitted[idx] == 1;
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
            containers::inplace_vector<std::pair<std::size_t, std::size_t>, 8> raced_pairs;
            if (plan.hybrid_race && plan.entries.size() >= 2) {
                containers::inplace_vector<std::pair<PlannedInterface, Endpoint>, 8> racers;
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
                    if (auto done = co_await race_staggered_attempts(socket, race_span, options, plan,
                            plan.fallback_delay, deadline, false, preparation_failed, saw_bound_attempt,
                            all_bound_eperm, last, connected_interface, hybrid_summary))
                        co_return std::move(*done);
                } else { raced_pairs.clear(); }
            }
            std::vector<std::pair<std::size_t, std::size_t>> deferred;
            auto try_attempt = [&](PlannedInterface const& iface, std::size_t ep_idx,
                platform::SocketDeadline stop, bool unbound) -> capy::task<std::optional<capy::results<Endpoint>>> {
                if (std::chrono::steady_clock::now() >= deadline)
                    co_return capy::results<Endpoint>{std::make_error_code(std::errc::timed_out), Endpoint{}};
                Endpoint endpoint = ordered[ep_idx];
                if (socket.is_open()) socket.close();
                auto const bind_idx = (unbound || (!options.binding.network && options.binding.auto_detect_interface &&
                    is_loopback_endpoint(endpoint))) ? std::uint32_t{0} : iface.index;
                platform::TcpSocketOptions selected;
                auto const& settings = tcp_interface_options(options, bind_idx, selected);
                endpoint = apply_link_local_scope(endpoint, settings);
                bool const dynamic_bind = !unbound && bind_idx != 0 &&
                    (options.binding.network || options.binding.auto_detect_interface || options.binding.network_strategy);
                if (dynamic_bind) saw_bound_attempt = true;
                if (settings.configured()) {
                    if (auto error = prepare_tcp_socket(socket, endpoint, settings, deadline)) {
                        socket.close();
                        if (dynamic_bind && error != std::errc::operation_not_permitted) all_bound_eperm = false;
                        if (dynamic_bind && platform::network::retry_interface_error(error)) { last = error; co_return std::nullopt; }
                        preparation_failed = true; co_return capy::results<Endpoint>{error, Endpoint{}};
                    }
                } else if (auto error = socket.open(endpoint.address().family())) {
                    if (dynamic_bind && error != std::errc::operation_not_permitted) all_bound_eperm = false;
                    last = error; co_return std::nullopt;
                }
                auto [error] = stop == deadline ? co_await socket.connect(endpoint) :
                    co_await corosio::timeout(socket.connect(endpoint), stop);
                if (!error) {
                    if (!settings.configured()) platform::tune_tcp_low_latency(socket.native_handle());
                    if (!unbound && plan.fallback_memory && bind_idx != 0) plan.fallback_memory->mark_healthy(bind_idx, endpoint.is_v6());
                    if (connected_interface) *connected_interface = settings.binding.interface_index;
                    co_return capy::results<Endpoint>{std::error_code{}, std::move(endpoint)};
                }
                if (error == capy::cond::canceled) co_return capy::results<Endpoint>{error, Endpoint{}};
                if (dynamic_bind && error != std::errc::operation_not_permitted) all_bound_eperm = false;
                last = error; co_return std::nullopt;
            };
            auto const stagger = plan.fallback_delay.count() > 0 ? plan.fallback_delay : kHappyEyeballsFallbackDelay;
            for (std::size_t iface_idx = 0; iface_idx < plan.entries.size(); ++iface_idx) {
                auto const& iface = plan.entries[iface_idx];
                bool const has_later_iface = iface_idx + 1 < plan.entries.size();
                RaceFailureSummary iface_summary{};
                auto is_ep_degraded = [&](Endpoint const& ep) noexcept {
                    return plan.parallel_fallback && plan.fallback_memory && iface.index != 0 &&
                        plan.fallback_memory->is_degraded(iface.index, plan_start_ms, ep.is_v6());
                };
                std::vector<std::size_t> active_eps;
                for (std::size_t ep_idx = 0; ep_idx < ordered.size(); ++ep_idx) {
                    if (std::ranges::contains(raced_pairs, std::pair{iface_idx, ep_idx})) continue;
                    auto const& ep = ordered[ep_idx];
                    if (!compatible(iface, ep)) continue;
                    if (is_ep_degraded(ep)) { deferred.emplace_back(iface_idx, ep_idx); continue; }
                    if (!admit(ep_idx)) continue;
                    active_eps.push_back(ep_idx);
                }
                bool const can_parallel = requires { Socket(socket.context()); };
                if (can_parallel && active_eps.size() >= 2) {
                    for (std::size_t base = 0; base < active_eps.size(); base += StaggeredRacer<Socket, Endpoint>::kMaxRacers) {
                        containers::inplace_vector<std::pair<PlannedInterface, Endpoint>, 8> batch;
                        auto const end = std::min(active_eps.size(), base + StaggeredRacer<Socket, Endpoint>::kMaxRacers);
                        for (std::size_t k = base; k < end; ++k) batch.emplace_back(iface, ordered[active_eps[k]]);
                        auto const batch_deadline = (has_later_iface || !deferred.empty() || end < active_eps.size())
                            ? std::min(deadline, std::chrono::steady_clock::now() +
                                stagger * static_cast<long long>(batch.size()))
                            : deadline;
                        if (batch.size() >= 2) {
                            auto const span = std::span<std::pair<PlannedInterface, Endpoint> const>(batch.data(), batch.size());
                            if (auto done = co_await race_staggered_attempts(socket, span, options, plan, stagger,
                                    batch_deadline, false, preparation_failed, saw_bound_attempt,
                                    all_bound_eperm, last, connected_interface, iface_summary)) {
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
                        } else if (auto done = co_await try_attempt(iface, active_eps[base], batch_deadline, false)) {
                            co_return std::move(*done);
                        }
                    }
                } else {
                    for (std::size_t k = 0; k < active_eps.size(); ++k) {
                        auto const ep_idx = active_eps[k];
                        auto const& ep = ordered[ep_idx];
                        auto stop = tcp_planned_deadline(deadline, plan, has_later_iface, k + 1 < active_eps.size(),
                            dual_stack, !deferred.empty());
                        if (auto done = co_await try_attempt(iface, ep_idx, stop, false)) {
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
                if (auto done = co_await try_attempt(iface, ep_idx, stop, false)) co_return std::move(*done);
            }
            if (plan.allow_unbound_fallback && saw_bound_attempt && all_bound_eperm) {
                PlannedInterface unbound{};
                std::vector<std::pair<PlannedInterface, Endpoint>> unbound_batch;
                for (std::size_t ep_idx = 0; ep_idx < ordered.size(); ++ep_idx)
                    if (admit(ep_idx)) unbound_batch.emplace_back(unbound, ordered[ep_idx]);
                if constexpr (requires { Socket(socket.context()); }) {
                    if (unbound_batch.size() >= 2) {
                        RaceFailureSummary unbound_summary{};
                        auto const span = std::span<std::pair<PlannedInterface, Endpoint> const>(
                            unbound_batch.data(), std::min(unbound_batch.size(), StaggeredRacer<Socket, Endpoint>::kMaxRacers));
                        if (auto done = co_await race_staggered_attempts(socket, span, options, plan,
                                kHappyEyeballsFallbackDelay, deadline, true, preparation_failed,
                                saw_bound_attempt, all_bound_eperm, last, connected_interface, unbound_summary))
                            co_return std::move(*done);
                    }
                }
                for (std::size_t ep_idx = 0; ep_idx < ordered.size(); ++ep_idx) {
                    if (!admit(ep_idx)) continue;
                    auto stop = (dual_stack && ep_idx + 1 < ordered.size())
                        ? std::min(deadline, std::chrono::steady_clock::now() + kHappyEyeballsFallbackDelay) : deadline;
                    if (auto done = co_await try_attempt(unbound, ep_idx, stop, true)) co_return std::move(*done);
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
            if constexpr (std::ranges::forward_range<Range>) {
                std::size_t count = 0;
                for (auto const& _ : endpoints) {
                    if (++count >= 2) { multi_candidate = true; break; }
                }
            }
            if (!multi_candidate) return detail::connect_unconfigured_nodelay(socket,std::move(endpoints),std::move(condition));
        }
        return detail::connect_prepared(socket,std::move(endpoints),std::move(condition),options,preparation_failed,deadline,connected_interface);
    }
}
