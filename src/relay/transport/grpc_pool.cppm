// Borrowed-lease HTTP/2 gRPC multiplexed connection pool for proxy outbounds.
module relay:grpc_pool;
import std;
import grpc.headers;
import grpc.session;
import grpc.multiplex;
import grpc.connection;
import tls.profiles;
import tls.client_handshake_io;
import tls.connector;
import quic.ech_config;
import net.connection_pool;
import net.operation_token;
import capy;
import corosio;
import :types;
import :relay_pool;
import :server_interface;
import :tunnel_facade;
import :route_interface;
import :session_interface;
import :internal_decls;
import :quic_ech;
import :tls_dial;
import :reality_client;

namespace relay::grpc_pool {
    namespace g = grpc;
    using Connected = tls::detail::ConnectResult;
    using Mode = tls::detail::TransportMode;

    struct EndpointSpec {
        std::string_view host;
        std::uint16_t port;
        std::optional<std::size_t> bootstrap;
        tls_dial::Profile const* tls;
        g::RequestProfile const& request;
        g::ResponsePolicy response;
        g::Limits limits;
        std::size_t max_sessions;
        quic_ech::Profile const* ech = nullptr;
        std::optional<corosio::endpoint> fixed = bootstrap ? std::nullopt : parse_static_endpoint(host, port);
    };

    class Node {
        using Connector = tls_dial::Connector;
        corosio::io_context& context_;
        std::uint16_t port_;
        std::optional<std::size_t> bootstrap_;
        quic_ech::Profile const* ech_;
        bool authenticated_;
        DnsSlot ech_dns_;
        Session state_;
        std::optional<Connector> connector_;
    public:
        using Socket = typename Connector::Socket;
        inline Node(OutboundContext const& environment, EndpointSpec const& spec, TunnelFactory const* detour,
             TcpSocketOptions const& options, Mode mode)
            : context_(environment.context), port_(spec.port), bootstrap_(spec.bootstrap), ech_(spec.ech),
              authenticated_(spec.tls->authenticated() != nullptr), state_(environment.context) {
            environment.init_session(state_);
            auto* fixed = spec.fixed ? &*spec.fixed : nullptr;
            if (mode == Mode::layered)
                connector_.emplace(environment.context, *spec.tls, std::in_place, state_, environment.context, *detour,
                                   spec.host, spec.port, spec.bootstrap, fixed);
            else
                connector_.emplace(mode, environment.context,
                                   tls_dial::Resolver{state_, environment.context, spec.host, spec.port, spec.bootstrap, fixed},
                                   *spec.tls, options);
        }
        inline ~Node() { state_.close(); }
        auto start(Clock::time_point deadline) -> capy::task<Connected> {
            std::optional<quic::EchConfig> resolved_ech;
            if (ech_ && !authenticated_) {
                auto loaded = co_await ech_->resolve(state_, context_, ech_dns_, bootstrap_, port_, deadline, quic_ech::Transport::tcp);
                if (state_.closed) co_return Connected::failed;
                if (!loaded) co_return Clock::now() >= deadline ? Connected::timeout : Connected::failed;
                resolved_ech = std::move(*loaded);
            }
            co_return co_await connector_->start(deadline, resolved_ech ? &*resolved_ech : nullptr,
                [&](std::span<std::uint8_t const> wire) { return ech_ ? ech_->record_retry_configs(port_, wire, quic_ech::Transport::tcp) : std::nullopt; });
        }
        inline auto application() noexcept { return connector_->application(); }
        inline auto accepts_alpn() const noexcept -> bool {
            auto* selected = connector_->negotiated();
            if (!selected) return false;
            if (selected->alpn) return std::ranges::equal(*selected->alpn, std::string_view("h2"));
            return authenticated_;
        }
        inline auto cancel() noexcept -> void { ech_dns_.cancel(); connector_->cancel(); state_.close(); }
    };

    using Connection = g::OwnedConnection<Node, g::detail::ByteStreamReadPolicy, true>;

    // On-demand per-RPC coroutine dispatcher for gRPC multiplexed inbounds.
    // Keeps only 2 resident coroutines (I/O driver + accept loop) per idle H2
    // connection and spawns a child task only when a stream is accepted.
    template<class Channel, class Spawn>
    auto drive_server_channel(Session& parent, corosio::io_context& context, Channel& channel, Spawn&& spawn) -> capy::task<> {
        std::stop_callback stop_parent(parent.stop.get_token(), [&]() noexcept { channel.cancel(); });
        if (parent.closed) co_return;
        StreamTasks tasks;
        auto run_proto = [&]() -> capy::task<capy::results<>> {
            struct Close {
                Session& parent;
                bool normal = false;
                ~Close() { if (!normal) parent.close(); }
            } close{parent};
            auto res = co_await channel.run();
            close.normal = channel.finished() && !channel.failure();
            co_return res;
        };
        auto accept_loop = [&]() -> capy::task<capy::results<>> {
            while (!parent.closed) {
                if (auto ticket = channel.accept()) {
                    try {
                        tasks.start(context,spawn(*ticket));
                    } catch (...) {
                        typename Channel::Stream dropped(channel, *ticket);
                        dropped.cancel({grpc::Error::allocation});
                    }
                } else if (!co_await channel.wait_change()) break;
            }
            co_return capy::results<>{};
        };
        try {
            (void)co_await capy::when_all(run_proto(), accept_loop());
        } catch (...) {
            channel.cancel();
        }
        parent.close();
        channel.cancel();
        if (tasks.active()) co_await tasks.drain();
    }

    struct PoolWorker {
        using Conn = grpc_pool::Connection;
        using Pool = net::ConnectionPool<Conn, true>;
        OutboundContext environment_;
        EndpointSpec spec;
        TunnelFactory const* detour;
        TcpSocketOptions options;
        Mode mode;
        Pool pool;
        capy::async_mutex starting;
        PoolReaper reaper_;
        Conn* starting_connection = nullptr;
        bool stopped = false;

        inline PoolWorker(OutboundContext const& env, EndpointSpec value, TunnelFactory const* lower,
                   TcpSocketOptions selected, Mode m)
            : environment_(env), spec(value), detour(lower), options(selected), mode(m),
              pool(net::PoolOptions{.max_sessions = value.max_sessions, .max_leases = std::size_t{0}}) {}

        auto start_reaper() -> void { reaper_.start(environment_.context,pool); }
        inline auto environment() const noexcept -> OutboundContext const& { return environment_; }
        inline auto stop() noexcept -> void {
            stopped = true;
            reaper_.stop();
            if (auto* active = starting_connection) active->stop();
            pool.stop();
        }
        auto reap(bool reset) noexcept -> void {
            if (reset) pool.reset_network();
            else pool.trim_idle();
        }
        inline auto drained() const noexcept -> bool { return !reaper_.active() && !starting_connection && pool.drained(); }
        inline ~PoolWorker() { stop(); if (!drained()) std::terminate(); }

        auto acquire(std::stop_source& caller_stop, Clock::time_point deadline,
                            std::uint64_t exclude_seq = 0, bool* was_reused = nullptr)
            -> capy::task<std::expected<typename Pool::Lease, TunnelConnectResult>> {
            if (was_reused) *was_reused = false;
            if (stopped || caller_stop.stop_requested()) co_return std::unexpected(TunnelConnectResult::failed);
            auto now = Clock::now();
            if (now >= deadline) co_return std::unexpected(TunnelConnectResult::timeout);
            pool.reap(now);
            if (auto reused = pool.acquire(exclude_seq, now)) { if (was_reused) *was_reused = true; co_return std::move(*reused); }
            // The worker is serialized. An uncontended scoped_lock completes
            // inline, so only queued callers need a timeout and a second lookup.
            bool const queued = starting.is_locked();
            auto [lock_error, lock] = queued
                ? co_await net::OperationToken(corosio::timeout(starting.scoped_lock(), deadline), caller_stop)
                : co_await starting.scoped_lock();
            now = Clock::now();
            if (lock_error || caller_stop.stop_requested() || stopped || now >= deadline)
                co_return std::unexpected(now >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed);
            if (queued) {
                if (auto reused = pool.acquire(exclude_seq, now)) { if (was_reused) *was_reused = true; co_return std::move(*reused); }
            }
            auto creation = pool.reserve(now);
            if (!creation) co_return std::unexpected(TunnelConnectResult::failed);
            auto connection = std::make_unique<Conn>(environment_, spec, detour, options, mode);
            struct Starting {
                PoolWorker& worker;
                inline Starting(PoolWorker& owner, Conn* c) noexcept : worker(owner) { worker.starting_connection = c; }
                inline ~Starting() { worker.starting_connection = nullptr; }
            } registration(*this, connection.get());
            Connected connected;
            {
                std::stop_callback starting_cb(caller_stop.get_token(), [p = connection.get()]() noexcept { p->stop(); });
                connected = co_await connection->start(spec.request, spec.limits, spec.response, deadline);
            }
            if (connected != Connected::connected || caller_stop.stop_requested() || stopped)
                co_return std::unexpected(connected == Connected::timeout || Clock::now() >= deadline
                    ? TunnelConnectResult::timeout : TunnelConnectResult::failed);
            auto accepted = creation->commit(std::move(connection));
            if (!accepted) co_return std::unexpected(TunnelConnectResult::failed);
            reaper_.added(pool.size());
            accepted->connection().run(environment_.context);
            co_return std::move(*accepted);
        }
    };
}
