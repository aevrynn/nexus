module relay:hysteria2_outbound_pool;
import std;
import proxy.v4;
import hysteria2.client;
import quic.ech_config;
import hysteria2.client_profile;
import net.packet_stream_socket;
import net.unified_datagram;
import platform.socket_options;
import capy;
import corosio;
import :quic_ech;
import :types;
import :tunnel_facade;
import :session_interface;

namespace relay::hy2_pool {
    namespace h = hysteria2;
    inline auto next_profile_id() noexcept -> std::uint64_t {
        static std::atomic<std::uint64_t> counter{1};
        return counter.fetch_add(1, std::memory_order_relaxed);
    }
    struct Worker;
    struct Profile {
        std::string host;
        std::uint16_t port;
        std::optional<std::size_t> bootstrap;
        std::uint32_t timeout;
        std::unique_ptr<h::ClientProfile> client;
        bool udp, lazy_tcp_response, connection_reuse;
        std::size_t max_mux_streams;
        std::chrono::milliseconds pool_idle_timeout;
        TcpSocketOptions options;
        quic_ech::Profile ech;
        std::mutex mutex;
        std::uint64_t id = next_profile_id();
        std::atomic<std::uint64_t> workers_epoch{1};
        // Per-worker stream/UDP routing contexts.
        std::vector<std::shared_ptr<Worker>> physical;
        std::vector<std::shared_ptr<Worker>> layered;
        ~Profile();
    };
    struct LowerStream {
        pro::proxy<TunnelFacade> tunnel;
        auto send(std::span<std::uint8_t const> bytes) { return tunnel->send(bytes); }
        auto read(std::span<std::uint8_t> bytes) { return tunnel->read(bytes); }
        auto cancel() noexcept -> void { if (tunnel) tunnel->cancel(); }
    };
    struct LowerSession {
        Session session;
        LowerStream stream;
        explicit LowerSession(OutboundContext const& env) : session(env.context) {
            session.dns = env.resolve_dns(); session.local_dns = env.resolve_local_dns();
            session.tunnel_factories = env.factories; session.direct_tcp_options = env.direct_options;
        }
        ~LowerSession() { cancel(); }
        auto cancel() noexcept -> void { stream.cancel(); session.close(); }
    };
    struct Node {
        using Client = h::BasicClient<net::UnifiedDatagramSocket>;
        std::optional<LowerSession> lower;
        Client client;
        OutboundContext env;
        TunnelFactory const* detour;
        corosio::endpoint key_peer{};
        net::UdpEndpoint recorded_peer{};
        std::vector<std::uint8_t> key_ech;
        std::size_t active_streams = 0;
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
            platform::SocketBinding const& binding, h::ClientProfile::Tickets* tickets) -> capy::task<TunnelConnectResult> {
            if (stopping || Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            if (detour) {
                lower.emplace(env);
                lower->session.physical_peer = &recorded_peer;
                lower->stream.tunnel = (*detour)(lower->session, env.context, false);
                if (!lower->stream.tunnel) co_return TunnelConnectResult::failed;
                auto transport = lower->stream.tunnel->packet_transport();
                if (transport.kind == net::PacketTransportKind::none) co_return TunnelConnectResult::failed;
                auto connected = co_await lower->stream.tunnel->connect_packets(net::packet_peer_address(peer), deadline);
                if (stopping || lower->session.closed) co_return TunnelConnectResult::failed;
                if (connected != TunnelConnectResult::connected) co_return connected;
                if (!client.socket().attach_detour(lower->stream, transport, peer) || !co_await client.socket().prepare_detour(deadline))
                    co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            }
            if (stopping || Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            std::error_code socket_error;
            if (!client.start(peer, detour ? nullptr : &binding, ech, deadline, &socket_error, tickets)) {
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
        h::ClientProfile::Tickets tickets;
        std::vector<std::unique_ptr<Node>> nodes;
        bool stopped = false;
        Worker(OutboundContext const& value, Profile const& source, TcpSocketOptions selected, TunnelFactory const* via)
            : env(value), profile(source), options(std::move(selected)), detour(via) {}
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
            auto const carrier_cap = Node::Client::max_streams - 4;
            auto const stream_cap = profile.max_mux_streams ? std::min<std::size_t>(profile.max_mux_streams, carrier_cap) : carrier_cap;
            for (auto& n : nodes) {
                auto* node = n.get();
                if (node == skip || !node->pooled || node->stopping || node->released || node->failed || node->done) continue;
                if (node->active_streams >= stream_cap || !node->matches(peer, ech)) continue;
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
        auto quiesced() const noexcept -> bool {
            return std::ranges::all_of(nodes, [](auto const& node) {
                return node->released && node->shutdown_done && (!node->launched || (node->done && node->client.drained()));
            });
        }
        auto finish() -> void { collect(); if (!nodes.empty()) std::terminate(); }
    };
    inline Profile::~Profile() = default;
    inline auto slots(Profile& profile, bool is_layered) noexcept -> auto& {
        return is_layered ? profile.layered : profile.physical;
    }
    inline auto find_shared(Profile& profile, bool is_layered, corosio::io_context& context) noexcept -> std::shared_ptr<Worker> {
        for (auto const& worker : slots(profile, is_layered)) if (worker && &worker->env.context == &context) return worker;
        return {};
    }
    inline auto find(Profile& profile, bool is_layered, corosio::io_context& context) noexcept -> Worker* {
        for (auto const& worker : slots(profile, is_layered)) if (worker && &worker->env.context == &context) return worker.get();
        return nullptr;
    }
    inline auto find_cached(Profile& profile, bool is_layered, corosio::io_context& context) noexcept -> std::shared_ptr<Worker> {
        struct CacheSlot {
            std::uint64_t profile_id = 0;
            corosio::io_context const* ctx = nullptr;
            std::uint64_t epoch = 0;
            bool layered = false;
            std::weak_ptr<Worker> worker;
        };
        thread_local std::array<CacheSlot, 4> cache{};
        thread_local std::size_t next_slot = 0;
        auto const epoch = profile.workers_epoch.load(std::memory_order_acquire);
        for (auto const& e : cache) {
            if (e.profile_id == profile.id && e.layered == is_layered && e.ctx == &context && e.epoch == epoch) {
                if (auto w = e.worker.lock()) return w;
                break;
            }
        }
        std::shared_ptr<Worker> worker;
        std::uint64_t cached_epoch = 0;
        {
            std::lock_guard lock(profile.mutex);
            worker = find_shared(profile, is_layered, context);
            cached_epoch = profile.workers_epoch.load(std::memory_order_relaxed);
        }
        if (worker) {
            auto* dst = &cache[next_slot++ & 3];
            for (auto& e : cache) if (e.profile_id == profile.id && e.layered == is_layered && e.ctx == &context) { dst = &e; break; }
            *dst = CacheSlot{profile.id, &context, cached_epoch, is_layered, worker};
        }
        return worker;
    }
    inline auto initialize(Profile& profile, bool is_layered, OutboundContext const& env, TunnelFactory const* detour, bool direct) -> bool {
        std::lock_guard lock(profile.mutex); if (find(profile, is_layered, env.context) || (direct && !env.direct_options)) return false;
        auto& entries = slots(profile, is_layered); auto slot = std::ranges::find_if(entries, [](auto const& worker) { return !worker; });
        auto worker = std::make_shared<Worker>(env, profile, direct ? *env.direct_options : profile.options, detour);
        if (slot != entries.end()) *slot = std::move(worker); else entries.push_back(std::move(worker));
        profile.workers_epoch.fetch_add(1, std::memory_order_release);
        return true;
    }
    inline auto stop(Profile& profile, bool is_layered, corosio::io_context& context) noexcept -> void {
        std::shared_ptr<Worker> worker;
        {
            std::lock_guard lock(profile.mutex);
            worker = find_shared(profile, is_layered, context);
            if (worker) profile.workers_epoch.fetch_add(1, std::memory_order_release);
        }
        if (worker) worker->stop();
    }
    inline auto finish(Profile& profile, bool is_layered, corosio::io_context& context) noexcept -> void {
        std::lock_guard lock(profile.mutex);
        for (auto& worker : slots(profile, is_layered)) if (worker && &worker->env.context == &context) {
            worker->finish();
            worker.reset();
            profile.workers_epoch.fetch_add(1, std::memory_order_release);
            return;
        }
    }
}
