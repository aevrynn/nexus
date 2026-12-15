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

namespace relay::grpc_pool {
    namespace g = grpc;
    using Connected = tls::detail::ConnectResult;
    using Mode = tls::detail::TransportMode;

    struct CustomHandshake {
        using BuildFn = std::expected<tls::ClientHandshakeIo, std::string>(*)(
            void const* ctx, std::uint64_t now, std::uint64_t until, std::int64_t time, std::shared_ptr<void>& state);
        using VerifyFn = bool(*)(std::shared_ptr<void> const& state) noexcept;
        void const* ctx = nullptr;
        BuildFn build = nullptr;
        VerifyFn verified = nullptr;
        bool allow_empty_alpn = false;
    };

    struct EndpointSpec {
        std::string_view host;
        std::uint16_t port;
        std::optional<std::size_t> bootstrap;
        tls::ShapedClientProfile const* tls;
        g::RequestProfile const& request;
        g::ResponsePolicy response;
        g::Limits limits;
        std::size_t max_sessions;
        quic_ech::Profile const* ech = nullptr;
        CustomHandshake custom_tls{};
    };

    struct HandshakeProfileAdapter {
        tls::ShapedClientProfile const* tls = nullptr;
        CustomHandshake custom{};
        std::shared_ptr<void>* custom_state = nullptr;
        auto handshake(std::uint64_t now, std::uint64_t until, std::int64_t time,
                       std::span<std::uint8_t const> target = {}, quic::EchConfig const* ech_cfg = nullptr) const
            -> std::expected<tls::ClientHandshakeIo, std::string> {
            if (custom.build && custom_state) return custom.build(custom.ctx, now, until, time, *custom_state);
            if (!tls) return std::unexpected("missing gRPC TLS profile");
            return tls->handshake(now, until, time, target, ech_cfg);
        }
    };

    struct Resolver {
        Session& session;
        corosio::io_context& context;
        std::string_view host;
        std::uint16_t port;
        std::optional<std::size_t> bootstrap;
        DnsSlot slot;
        inline auto operator()(Clock::time_point deadline) -> capy::task<std::optional<std::vector<corosio::endpoint>>> {
            if (bootstrap)
                return resolve_bootstrap_owned(session, context, slot, *bootstrap, std::string(host), port, deadline);
            return resolve_local_owned(session, context, slot, std::string(host), port, deadline);
        }
        inline auto connected(corosio::endpoint const& endpoint) noexcept -> void { session.record_physical_peer(endpoint); }
        inline auto cancel() noexcept -> void { slot.cancel(); }
    };

    struct Lower {
        using Candidates = LowerConnector::Candidates;
        Session& session;
        LowerConnector connector;
        inline Lower(Session& state, OutboundContext const& environment, TunnelFactory const& detour,
              std::string_view host, std::uint16_t port, std::optional<std::size_t> bootstrap)
            : session(state), connector{{}, &environment.context, &detour, host, port, bootstrap} {}
        inline auto connect(Clock::time_point deadline, Candidates& candidates) -> capy::task<Connected> {
            switch (co_await connector.connect(session, deadline, candidates)) {
            case TunnelConnectResult::connected: co_return Connected::connected;
            case TunnelConnectResult::retryable: co_return Connected::retryable;
            case TunnelConnectResult::timeout: co_return Connected::timeout;
            default: co_return Connected::failed;
            }
        }
        inline auto retry() noexcept -> bool { return connector.retry(); }
        inline auto read(std::span<std::uint8_t> bytes) { return connector.tunnel->read(bytes); }
        inline auto send(std::span<std::uint8_t const> bytes) { return connector.tunnel->send(bytes); }
        inline auto close_output() { return connector.tunnel->close_output(); }
        inline auto cancel() noexcept -> void { connector.cancel(); }
    };

    class Node {
        using Connector = tls::detail::UnifiedConnector<Resolver, Lower, HandshakeProfileAdapter>;
        corosio::io_context& context_;
        std::uint16_t port_;
        std::optional<std::size_t> bootstrap_;
        quic_ech::Profile const* ech_;
        CustomHandshake custom_tls_;
        std::shared_ptr<void> custom_state_;
        HandshakeProfileAdapter adapter_;
        DnsSlot ech_dns_;
        Session state_;
        std::optional<Connector> connector_;
    public:
        using Socket = typename Connector::Socket;
        inline Node(OutboundContext const& environment, EndpointSpec const& spec, TunnelFactory const* detour,
             TcpSocketOptions const& options, Mode mode)
            : context_(environment.context), port_(spec.port), bootstrap_(spec.bootstrap), ech_(spec.ech),
              custom_tls_(spec.custom_tls), adapter_{spec.tls, spec.custom_tls, &custom_state_}, state_(environment.context) {
            state_.dns = environment.resolve_dns();
            state_.local_dns = environment.resolve_local_dns();
            state_.route_snapshot = environment.resolve_route_snapshot();
            state_.tunnel_factories = environment.factories;
            state_.direct_tcp_options = environment.direct_options;
            if (mode == Mode::layered)
                connector_.emplace(environment.context, adapter_, std::in_place, state_, environment, *detour,
                                   spec.host, spec.port, spec.bootstrap);
            else
                connector_.emplace(mode, environment.context,
                                   Resolver{state_, environment.context, spec.host, spec.port, spec.bootstrap, {}},
                                   adapter_, options);
        }
        inline ~Node() { state_.close(); }
        inline auto start(Clock::time_point deadline) -> capy::task<Connected> {
            std::optional<quic::EchConfig> resolved_ech;
            if (ech_ && !custom_tls_.build) {
                auto loaded = co_await ech_->resolve(state_, context_, ech_dns_, bootstrap_, port_, deadline, quic_ech::Transport::tcp);
                if (state_.closed) co_return Connected::failed;
                if (!loaded) co_return Clock::now() >= deadline ? Connected::timeout : Connected::failed;
                resolved_ech = std::move(*loaded);
            }
            auto res = co_await connector_->start(deadline, resolved_ech ? &*resolved_ech : nullptr,
                [&](std::span<std::uint8_t const> wire) { return ech_ ? ech_->record_retry_configs(port_, wire, quic_ech::Transport::tcp) : std::nullopt; });
            if (res == Connected::connected && custom_tls_.verified && !custom_tls_.verified(custom_state_)) {
                if (auto* app = connector_->application()) (void)co_await app->close_notify(std::min(deadline, Clock::now() + std::chrono::seconds(2)));
                co_return Connected::failed;
            }
            co_return res;
        }
        inline auto application() noexcept { return connector_->application(); }
        inline auto accepts_alpn() const noexcept -> bool {
            auto* selected = connector_->negotiated();
            if (!selected) return false;
            if (selected->alpn) return std::ranges::equal(*selected->alpn, std::string_view("h2"));
            return custom_tls_.allow_empty_alpn;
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
        std::size_t active = 0;
        capy::async_event done;
        auto finish = [&]() noexcept {
            if (active > 0) --active;
            if (active == 0) done.set();
        };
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
                bool dispatched = false;
                while (!parent.closed) {
                    auto ticket = channel.accept();
                    if (!ticket) break;
                    dispatched = true;
                    ++active;
                    try {
                        capy::run_async(context.get_executor(),
                            [finish]() noexcept { finish(); },
                            [finish](std::exception_ptr) noexcept { finish(); })(
                            spawn(*ticket));
                    } catch (...) {
                        finish();
                        typename Channel::Stream dropped(channel, *ticket);
                        dropped.cancel({grpc::Error::allocation});
                    }
                }
                if (dispatched) continue;
                if (!co_await channel.wait_change()) break;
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
        while (active > 0) {
            done.clear();
            if (active == 0) break;
            auto [ec] = co_await done.wait();
            if (ec && active > 0) co_await capy::yield_to_executor();
        }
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
        capy::async_event stop_ev_;
        Conn* starting_connection = nullptr;
        bool stopped = false, reaper_active_ = false;

        inline PoolWorker(OutboundContext const& env, EndpointSpec value, TunnelFactory const* lower,
                   TcpSocketOptions selected, Mode m)
            : environment_(env), spec(value), detour(lower), options(selected), mode(m),
              pool(net::PoolOptions{.max_sessions = value.max_sessions, .max_leases = std::size_t{0}}) {}

        inline auto reap_loop() -> capy::task<> {
            struct Done { bool& flag; ~Done() { flag = false; } } done{reaper_active_};
            while (!stopped) {
                stop_ev_.clear();
                if (stopped) break;
                auto [ec] = co_await corosio::timeout(stop_ev_.wait(), Clock::now() + std::chrono::seconds(10));
                if (stopped || ec != capy::cond::timeout) break;
                pool.reap(Clock::now());
            }
        }

        inline auto start_reaper() -> void {
            if (stopped || reaper_active_) return;
            reaper_active_ = true;
            capy::run_async(environment_.context.get_executor(), [] {}, [this](std::exception_ptr) noexcept {
                reaper_active_ = false;
            })(reap_loop());
        }

        inline auto environment() const noexcept -> OutboundContext const& { return environment_; }
        inline auto stop() noexcept -> void {
            stopped = true;
            stop_ev_.set();
            if (auto* active = starting_connection) active->stop();
            pool.stop();
        }
        inline auto drained() const noexcept -> bool { return !reaper_active_ && !starting_connection && pool.drained(); }
        inline ~PoolWorker() { stop(); if (!drained()) std::terminate(); }

        inline auto acquire(std::stop_source& caller_stop, Clock::time_point deadline,
                            std::uint64_t exclude_seq = 0, bool* was_reused = nullptr)
            -> capy::task<std::expected<typename Pool::Lease, TunnelConnectResult>> {
            if (was_reused) *was_reused = false;
            if (stopped || caller_stop.stop_requested()) co_return std::unexpected(TunnelConnectResult::failed);
            if (Clock::now() >= deadline) co_return std::unexpected(TunnelConnectResult::timeout);
            pool.reap(Clock::now());
            if (auto reused = pool.acquire(exclude_seq)) { if (was_reused) *was_reused = true; co_return std::move(*reused); }
            auto wait = corosio::timeout(starting.scoped_lock(), deadline);
            auto [lock_error, lock] = co_await net::OperationToken(std::move(wait), caller_stop);
            if (lock_error || caller_stop.stop_requested() || stopped || Clock::now() >= deadline)
                co_return std::unexpected(Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed);
            if (auto reused = pool.acquire(exclude_seq)) { if (was_reused) *was_reused = true; co_return std::move(*reused); }
            auto creation = pool.reserve();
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
            accepted->connection().run(environment_.context);
            co_return std::move(*accepted);
        }
    };

    template<class Profile>
    auto slots(Profile& profile, Mode mode) noexcept -> auto& {
        if (mode == Mode::layered) return profile.layered;
        if (mode == Mode::fast_open) return profile.fast;
        return profile.physical;
    }

    template<class Profile>
    auto find(Profile& profile, Mode mode, corosio::io_context& context) noexcept {
        for (auto const& slot : slots(profile, mode))
            if (slot && &slot->environment().context == &context) return slot.get();
        return static_cast<typename std::remove_reference_t<decltype(slots(profile, mode))>::value_type::element_type*>(nullptr);
    }

    template<class Profile>
    auto find_cached(Profile& profile, Mode mode, corosio::io_context& context) noexcept {
        using Worker = typename std::remove_reference_t<decltype(slots(profile, mode))>::value_type::element_type;
        return cached_worker_ptr<Worker, Mode>(profile.workers_epoch, profile.mutex, &context, mode, [&]() noexcept {
            return find(profile, mode, context);
        });
    }

    template<class Profile>
    auto stop(Profile& profile, corosio::io_context& context) noexcept -> void {
        for (auto mode : {Mode::physical, Mode::layered, Mode::fast_open}) {
            typename std::remove_reference_t<decltype(slots(profile, mode))>::value_type::element_type* worker = nullptr;
            { std::lock_guard lock(profile.mutex); worker = find(profile, mode, context); if (worker) profile.workers_epoch.bump(); }
            if (worker) worker->stop();
        }
    }

    template<class Profile>
    auto reap(Profile& profile, corosio::io_context& context) noexcept -> void {
        for (auto mode : {Mode::physical, Mode::layered, Mode::fast_open}) {
            typename std::remove_reference_t<decltype(slots(profile, mode))>::value_type::element_type* worker = nullptr;
            { std::lock_guard lock(profile.mutex); worker = find(profile, mode, context); }
            if (worker) {
                if constexpr (requires { worker->reap(); }) worker->reap();
                else if constexpr (requires { worker->grpc; }) worker->grpc.pool.reap(Clock::time_point::max());
                else worker->pool.reap(Clock::time_point::max());
            }
        }
    }

    template<class Profile>
    auto drained(Profile& profile, corosio::io_context& context) noexcept -> bool {
        std::lock_guard lock(profile.mutex);
        for (auto mode : {Mode::physical, Mode::layered, Mode::fast_open})
            for (auto const& worker : slots(profile, mode))
                if (worker && &worker->environment().context == &context && !worker->drained()) return false;
        return true;
    }

    template<class Profile>
    auto finish(Profile& profile, corosio::io_context& context) noexcept -> void {
        std::lock_guard lock(profile.mutex);
        for (auto mode : {Mode::physical, Mode::layered, Mode::fast_open})
            for (auto& worker : slots(profile, mode))
                if (worker && &worker->environment().context == &context) {
                    if (!worker->drained()) std::terminate();
                    worker.reset();
                    profile.workers_epoch.bump();
                    break;
                }
    }

    template<class Profile, class MakeWorker>
    auto install_worker(Profile& profile, Mode mode, OutboundContext const& environment,
                        bool direct, MakeWorker&& make_worker) -> bool {
        std::lock_guard lock(profile.mutex);
        if (find(profile, mode, environment.context) || (direct && !environment.direct_options)) return false;
        auto& entries = slots(profile, mode);
        auto slot = std::ranges::find_if(entries, [](auto const& value) { return !value; });
        auto worker = make_worker(direct ? *environment.direct_options : profile.options);
        if (!worker) return false;
        bool append = slot == entries.end();
        if (append) entries.reserve(entries.size() + 1);
        if (!append) *slot = std::move(worker);
        else entries.push_back(std::move(worker));
        profile.workers_epoch.bump();
        return true;
    }

    template<class Profile, class MakeTunnel, class InitWorker>
    auto make_tunnel_factory(std::unique_ptr<Profile> profile, std::uint32_t timeout,
                             MakeTunnel make_tunnel, InitWorker init_worker) -> TunnelFactory {
        auto need_direct = profile->options.configured() || profile->fast_open;
        auto* borrowed = profile.get();
        TunnelFactory factory{
            [profile = std::move(profile), make_tunnel](Session& session, corosio::io_context& context,
                                                        bool local, TcpSocketOptions const*) -> pro::proxy<TunnelFacade> {
                if (auto* fast = find_cached(*profile, Mode::fast_open, context))
                    return make_tunnel(session, *fast, *profile, local);
                auto* worker = find_cached(*profile, Mode::physical, context);
                return worker ? make_tunnel(session, *worker, *profile, local) : pro::proxy<TunnelFacade>{};
            },
            timeout,
            [borrowed, make_tunnel](Session& session, corosio::io_context& context,
                                    TunnelFactory const&, bool local) -> pro::proxy<TunnelFacade> {
                auto* worker = find_cached(*borrowed, Mode::layered, context);
                return worker ? make_tunnel(session, *worker, *borrowed, local) : pro::proxy<TunnelFacade>{};
            },
            std::nullopt, need_direct};
        factory.pinned_egress = PinnedEgress::from(borrowed->options.binding);
        factory.start_context = [borrowed, init_worker](OutboundContext const& environment,
                                                        TunnelFactory const* detour, bool direct) {
            auto fast = direct && environment.direct_options
                ? environment.direct_options->tcp_fast_open.value_or(false) : borrowed->fast_open;
            return detour ? init_worker(*borrowed, Mode::layered, environment, detour, direct)
                          : init_worker(*borrowed, fast ? Mode::fast_open : Mode::physical, environment, nullptr, direct);
        };
        factory.stop_context = [borrowed](corosio::io_context& context) noexcept { stop(*borrowed, context); };
        factory.reap_context = [borrowed](corosio::io_context& context) noexcept { reap(*borrowed, context); };
        factory.quiesced_context = [borrowed](corosio::io_context& context) noexcept { return drained(*borrowed, context); };
        factory.finish_context = [borrowed](corosio::io_context& context) noexcept { finish(*borrowed, context); };
        return factory;
    }
}
