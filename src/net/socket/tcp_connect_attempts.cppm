export module net.tcp_connect:attempts;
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
                    if (auto err = (settings.binding.protect_path.empty() ? prepare_tcp_socket(sock, ep, settings, deadline) :
                        co_await prepare_protected_tcp(sock, ep, settings, deadline))) {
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
                // One task per in-flight socket and at most one stagger timer.
                containers::inplace_vector<capy::task<capy::results<>>, kMaxRacers+1> tasks;
                if (stagger_delay.count() <= 0) {
                    for (std::size_t i = 1; i < count; ++i) start_ev[i].set();
                } else {
                    tasks.push_back(schedule_slots());
                }
                for (std::size_t i = 0; i < count; ++i) tasks.push_back(run_slot(i));
                (void)co_await capy::when_all(std::span(tasks));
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

        // All attempts borrow state from the owning connect_prepared frame.
        // Keep the endpoint range and the admission predicate out of their types.
        template<class Socket>
        struct ConnectAttempts {
            using Endpoint = typename Socket::endpoint_type;
            using Result = capy::task<std::optional<capy::results<Endpoint>>>;
            using Batch = std::span<std::pair<PlannedInterface, Endpoint> const>;
            Socket& socket;
            platform::TcpSocketOptions const& options;
            InterfacePlan const& plan;
            platform::SocketDeadline deadline;
            bool& preparation_failed;
            bool& saw_bound_attempt;
            bool& all_bound_eperm;
            std::error_code& last;
            std::uint32_t* connected_interface;

            auto race(Batch racers, std::chrono::milliseconds stagger_delay,
                platform::SocketDeadline stop, bool unbound, RaceFailureSummary& summary) const -> Result {
                if constexpr (!requires { Socket(socket.context()); }) {
                    co_return std::nullopt;
                } else {
                    StaggeredRacer<Socket, Endpoint> racer{
                        socket, racers, options, plan, stagger_delay, stop, unbound,
                        preparation_failed, saw_bound_attempt, all_bound_eperm, last, connected_interface, summary};
                    co_return co_await racer.run();
                }
            }

            auto single(PlannedInterface const& iface, Endpoint const& candidate,
                platform::SocketDeadline stop, bool unbound) const -> Result {
                if (std::chrono::steady_clock::now() >= deadline)
                    co_return capy::results<Endpoint>{std::make_error_code(std::errc::timed_out), Endpoint{}};
                Endpoint endpoint = candidate;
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
                    if (auto error = (settings.binding.protect_path.empty() ? prepare_tcp_socket(socket, endpoint, settings, deadline) :
                        co_await prepare_protected_tcp(socket, endpoint, settings, deadline))) {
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
            }
        };
    }
}

template struct net::detail::ConnectAttempts<corosio::tcp_socket>;
