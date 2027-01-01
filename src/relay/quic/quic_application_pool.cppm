module relay:quic_application_pool;
import std;
import proxy.v4;
import relay.quic_application_client;
import quic.ech_config;
import relay.quic_application_client_profile;
import quic.transport_options;
import net.udp_socket;
import net.unified_datagram;
import platform.socket_options;
import capy;
import corosio;
import :internal_decls;
import :relay_pool;
import :transport_workers;
import :lower_packet_stream;
import :quic_ech;
import :types;
import :tunnel_facade;
import :session_interface;

namespace relay::quic_pool {
    using Mode = transport_workers::Mode;
    struct Worker;
    struct Profile {
        DialTarget target;
        std::unique_ptr<quic_app::ClientProfile> client;
        bool udp, pool_tcp, pool_udp;
        std::size_t max_mux_streams;
        std::chrono::milliseconds pool_idle_timeout;
        TcpSocketOptions options;
        quic_ech::Profile ech;
        std::mutex mutex;
        WorkerEpoch workers_epoch;
        // Per-worker stream/UDP routing contexts.
        std::vector<std::shared_ptr<Worker>> physical;
        std::vector<std::shared_ptr<Worker>> layered;
        ~Profile();
    };
    struct Node {
        using Client = quic_app::Client;
        net::UdpEndpoint recorded_peer{};
        std::unique_ptr<LowerPacketStream> lower;
        Client client;
        OutboundContext const& env;
        TunnelFactory const* detour;
        corosio::endpoint key_peer{};
        std::vector<std::uint8_t> key_ech;
        // The creating tunnel holds the first lease, even for unpooled UDP.
        // A stop during protected socket setup must not release a borrowed node.
        std::size_t active_streams = 1;
        Clock::time_point last_used{};
        capy::async_event ready_event;
        bool launched = false, done = false, released = false, shutdown_done = true, stopping = false;
        bool pooled = false, auth_ready = false, connecting = false, failed = false;
        explicit Node(OutboundContext const& value, Profile const& profile, TunnelFactory const* via)
            : client(value.context, *profile.client), env(value), detour(via) {}
        auto alive() noexcept -> bool {
            return !stopping && !released && !failed && !done && client.driver().running();
        }
        auto matches(corosio::endpoint const& peer, quic::EchConfig const* ech) const noexcept -> bool {
            if (key_peer != peer) return false;
            if (!ech) return key_ech.empty();
            return key_ech.size() == ech->wire.size() && std::equal(key_ech.begin(), key_ech.end(), ech->wire.begin());
        }
        auto start(corosio::endpoint peer, Clock::time_point deadline, quic::EchConfig const* ech,
            platform::SocketBinding const& binding) -> capy::task<TunnelConnectResult> {
            if (stopping || Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            std::error_code socket_error;
            if (detour) {
                lower = std::make_unique<LowerPacketStream>(env.context);
                env.init_session(lower->session);
                lower->session.physical_peer = &recorded_peer;
                auto connected = co_await lower->connect(*detour, env.context, client.socket(), peer, deadline);
                if (connected != TunnelConnectResult::connected) co_return connected;
            }
            if (stopping || Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            auto result = !detour && !binding.protect_path.empty()
                ? co_await client.start_protected(peer, binding, ech, deadline, socket_error)
                : client.start(peer, detour ? nullptr : &binding, ech, deadline, &socket_error);
            if (stopping) co_return TunnelConnectResult::failed;
            if (!result) {
                if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                co_return platform::network::retry_interface_error(socket_error) ?
                    TunnelConnectResult::retryable : TunnelConnectResult::failed;
            }
            if (!detour) recorded_peer = traffic_endpoint(peer);
            try {
                capy::run_async(env.context.get_executor(),
                    [this](auto) noexcept { done = true; failed = true; connecting = false; ready_event.set(); },
                    [this](std::exception_ptr) noexcept { client.finish(); done = true; failed = true; connecting = false; ready_event.set(); })(client.run());
                launched = true;
            } catch (...) { abort(); throw; }
            co_return TunnelConnectResult::connected;
        }
        auto shutdown() -> capy::task<capy::results<>> {
            auto deadline = Clock::now() + std::chrono::milliseconds(250);
            while (!client.shutdown_drained() && !client.shutdown_failed() && Clock::now() < deadline) {
                auto& changed = client.driver().changed();
                changed.clear();
                if (client.shutdown_drained() || client.shutdown_failed()) break;
                auto [error] = co_await corosio::timeout(changed.wait(), deadline);
                if (error) break;
            }
            client.finish(); co_return capy::results<>{};
        }
        auto abort() noexcept -> void { stopping = true; pooled = false; connecting = false; ready_event.set(); client.finish(); if (lower) lower->cancel(); }
        auto stop() noexcept -> void {
            pooled = false; connecting = false; ready_event.set();
            if (std::exchange(stopping, true)) return;
            if (!launched || done) { client.finish(); if (lower) lower->cancel(); return; }
            client.begin_shutdown(); shutdown_done = false;
            try {
                capy::run_async(env.context.get_executor(), [this](auto) noexcept { shutdown_done = true; },
                    [this](std::exception_ptr) noexcept { client.finish(); shutdown_done = true; })(shutdown());
            } catch (...) { client.finish(); shutdown_done = true; }
        }
        auto release() noexcept -> void {
            if (std::exchange(released, true)) return;
            stop(); client.joined();
        }
    };
    struct Worker {
        OutboundContext env;
        Profile const& profile;
        TcpSocketOptions options;
        TunnelFactory const* detour;
        std::vector<std::unique_ptr<Node>> nodes;
        bool stopped = false;
        Worker(OutboundContext const& value, Profile const& source, TcpSocketOptions selected, TunnelFactory const* via)
            : env(value), profile(source), options(std::move(selected)), detour(via) {}
        auto environment() const noexcept -> OutboundContext const& { return env; }
        auto collect() -> void {
            auto now = Clock::now();
            auto const idle_limit = std::min(profile.client->transport().idle_timeout, profile.pool_idle_timeout);
            for (auto& node : nodes) {
                if (!node->pooled || node->released || node->active_streams) continue;
                if (stopped || !node->alive() || (node->auth_ready && now - node->last_used >= idle_limit)) {
                    node->pooled = false;
                    if (!node->auth_ready) node->abort();
                    node->release();
                }
            }
            std::erase_if(nodes, [](auto const& node) {
                return node->released && node->shutdown_done && (!node->launched || (node->done && node->client.drained()));
            });
        }
        auto find_pooled(corosio::endpoint const& peer, quic::EchConfig const* ech, Node* skip = nullptr) -> Node* {
            collect();
            if (stopped) return nullptr;
            Node* best_ready = nullptr; Node* best_connecting = nullptr;
            auto const stream_cap = profile.max_mux_streams;
            for (auto& n : nodes) {
                auto* node = n.get();
                if (node == skip || !node->pooled || node->stopping || node->released || node->failed || node->done) continue;
                if ((stream_cap && node->active_streams >= stream_cap) || !node->matches(peer, ech)) continue;
                if (node->auth_ready && node->client.driver().running()) {
                    if (!best_ready || node->active_streams < best_ready->active_streams) best_ready = node;
                } else if (node->connecting) {
                    if (!best_connecting || node->active_streams < best_connecting->active_streams) best_connecting = node;
                }
            }
            return best_ready ? best_ready : best_connecting;
        }
        auto create() -> Node* {
            collect(); if (stopped) return nullptr;
            auto node = std::make_unique<Node>(env, profile, detour); auto* result = node.get();
            nodes.push_back(std::move(node)); return result;
        }
        auto stop() noexcept -> void {
            stopped = true;
            for (auto& node : nodes) {
                node->pooled = false;
                if (node->active_streams == 0 && !node->released) node->release();
                else node->stop();
            }
        }
        auto drained() const noexcept -> bool {
            return std::ranges::all_of(nodes, [](auto const& node) {
                return node->released && node->shutdown_done && (!node->launched || (node->done && node->client.drained()));
            });
        }
        auto reap(bool force) noexcept -> void {
            for (auto& node : nodes) {
                if (node->released) continue;
                if (node->pooled && !node->active_streams) {
                    node->pooled = false;
                    if (force || !node->auth_ready) node->abort();
                    node->release();
                } else if (force) {
                    bool migrated = false;
                    if (!detour && node->auth_ready && node->active_streams && node->client.can_active_migrate()) {
                        auto physical = options.binding;
                        if (physical.network) {
                            auto paths = (*physical.network)(node->key_peer.is_v6());
                            if (!paths.indices.empty()) physical.interface_index = paths.indices.front();
                            physical.network.reset();
                        }
                        migrated = node->client.migrate(&physical).has_value();
                    }
                    if (!migrated) node->abort();
                }
            }
            collect();
        }
    };
    inline Profile::~Profile() = default;

    // A tunnel can still be resolving when its context retires. Lock the
    // cached weak pointer before borrowing the worker across any suspension.
    inline auto acquire(Profile& profile, Mode mode, corosio::io_context& context) -> std::shared_ptr<Worker> {
        return cached_worker_weak<Worker>(profile.workers_epoch, profile.mutex, &context, mode, [&] {
            auto const epoch = profile.workers_epoch.load_locked();
            for (auto const& worker : transport_workers::slots(profile, mode))
                if (worker && &worker->env.context == &context) return std::pair{worker, epoch};
            return std::pair{std::shared_ptr<Worker>{}, epoch};
        }, [](Worker const&) noexcept { return true; });
    }
}
