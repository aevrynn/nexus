module;
#include "../../../include/nexus/protocol_multiplex_transport.h"

module relay;
import std;
import capy;
import corosio;
import proxy.v5;
import relay.plugin;
import net.operation_token;
import net.connection_pool;
import net.datagram_frame;
import net.unified_stream;
import :multiplex_client;
import :multiplex_pool;
import :multiplex_session;
import :transport_workers;
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
import :multiplex_tls;
import :secure_proxy;
import :tcp_proxy_handshake;
import :transport_helpers;
import :http_tunnel_pool;
import :http_tunnel_profile;
import tls.profiles;
#endif

namespace relay::multiplex {
    namespace {
        auto failure(Time deadline) noexcept -> Result {
            return Clock::now() >= deadline ? Result::timeout : Result::failed;
        }
    }

    auto Parent::start(this Parent& self, Time deadline) -> capy::task<Result> {
        auto& worker = self.worker_;
        auto const& profile = worker.profile;
        auto const& target = profile.target;
        auto& context = worker.env.context;
        self.starting_ = true;
        struct Starting {
            Parent& parent;
            ~Starting() { parent.starting_ = false; }
        } done{self};
        if (profile.decorator) {
            auto const& decorator = *profile.decorator;
            self.decorated_ = std::make_unique<DecoratedCarrier>(worker.env, decorator.inner, worker.detour, worker.direct);
            auto result = co_await self.decorated_->connect(target, deadline);
            if (result != Result::connected || self.stopped_) co_return failure(deadline);
            auto& protocol = self.protocol_.emplace(profile.api(), profile.limits(), worker.state.get(),
                self.decorated_->io(), &worker.buffers, decorator.transport.table->stream_flags);
            co_return co_await protocol.start(deadline) ? Result::connected : failure(deadline);
        }
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
        if (worker.http_tunnel) {
            Index skip = 0;
            for (unsigned i = 0; i < 2; ++i) {
                self.rpc_ = std::make_unique<RpcCarrier>(*worker.http_tunnel);
                auto connected = co_await self.rpc_->connect(deadline, skip);
                if (connected == Result::connected && !self.stopped_) {
                    auto& protocol = self.protocol_.emplace(*profile.handle, worker.state.get(), self.rpc_->io(), &worker.buffers);
                    if (co_await protocol.start(deadline)) co_return Result::connected;
                }
                if (self.stopped_ || Clock::now() >= deadline || i != 0) break;
                skip = self.rpc_->retry(*profile.handle);
                if (!skip) break;
                self.protocol_.reset();
                self.rpc_.reset();
            }
            co_return failure(deadline);
        }
        if (profile.secure) {
            self.secure_ = std::make_unique<SecureCarrier>(worker.env, target, *profile.secure,
                                                           worker.options, worker.mode, worker.detour);
            auto connected = co_await self.secure_->connect(deadline);
            if (connected != Result::connected || self.stopped_) co_return failure(deadline);
            self.protocol_.emplace(*profile.handle, worker.state.get(), self.secure_->io(), &worker.buffers);
        } else
#endif
        {
            self.raw_ = std::make_unique<RawCarrier>(worker.env, worker.detour != nullptr);
            auto connected = co_await self.raw_->connect(context, worker.mode, target, worker.options, worker.detour, deadline);
            if (connected != Result::connected || self.stopped_) co_return failure(deadline);
            self.protocol_.emplace(*profile.handle, worker.state.get(), self.raw_->io(), &worker.buffers);
        }
        if (!co_await self.protocol_->start(deadline) || self.stopped_) co_return failure(deadline);
        co_return Result::connected;
    }

    auto Worker::create(this Worker& self, Pool::Creation ticket, Time deadline, std::stop_token stop, bool warm)
        -> capy::task<Acquired> {
        // Wake serial dialers only after the reservation is published or
        // returned. Cancellation callbacks may synchronously release a sibling.
        utility::scope_exit notify{[&]() noexcept {
            ticket.reset();
            self.changed.set();
        }};
        if (self.stopped() || stop.stop_requested() || (warm && !self.env.prewarm_allowed()))
            co_return std::unexpected(Result::failed);
        auto parent = std::make_unique<Parent>(self, self.changed, self.profile.limits().max_streams);
        Result rc;
        {
            ++self.starting;
            utility::scope_exit remove{[&]() noexcept { --self.starting; }};
            auto abort = [p = parent.get()]() noexcept { p->cancel(); };
            std::stop_callback cancel(stop, abort);
            std::stop_callback reset(self.generation.get_token(), abort);
            rc = co_await parent->start(deadline);
        }
        if (rc != Result::connected || self.stopped() || stop.stop_requested() || Clock::now() >= deadline ||
            (warm && !self.env.prewarm_allowed())) co_return std::unexpected(failure(deadline));
        auto accepted = ticket.commit(std::move(parent));
        if (!accepted) co_return std::unexpected(Result::failed);
        accepted->connection().launch(self.env.context);
        co_return std::move(*accepted);
    }

    auto Worker::acquire(this Worker& self, std::stop_source& stop, Time deadline, Index skip, bool& reused)
        -> capy::task<Acquired> {
        reused = false;
        auto serial = (self.profile.api().requirements & NX_MULTIPLEX_SERIAL_DIAL) != 0;
        auto spread = self.profile.decorator ? self.profile.decorator->min_streams : 0u;
        while (!self.stopped() && !stop.stop_requested() && Clock::now() < deadline) {
            auto now = Clock::now();
            self.pool.reap(now, self.pool.options().min_idle && self.env.prewarm_allowed());
            if (auto lease = self.pool.acquire(skip, now, spread)) {
                reused = true;
                co_return std::move(*lease);
            }
            if (!serial || !self.starting) {
                auto creation = self.pool.reserve(now);
                if (creation) co_return co_await self.create(std::move(*creation), deadline, stop.get_token(), false);
                if (creation.error() != net::PoolError::full) break;
                if (spread) {
                    if (auto lease = self.pool.acquire(skip, now, std::numeric_limits<std::size_t>::max())) {
                        reused = true;
                        co_return std::move(*lease);
                    }
                    break;
                }
                if (skip) break;
            }
            self.changed.clear();
            auto [ec] = co_await net::OperationToken(corosio::timeout(self.changed.wait(), deadline), stop);
            if (ec) break;
        }
        co_return std::unexpected(failure(deadline));
    }

    namespace {
        struct Monitor {
            Worker* owner;
            explicit Monitor(Worker& w) noexcept : owner(&w) { w.monitoring = true; }
            Monitor(Monitor const&) = delete;
            Monitor(Monitor&& other) noexcept : owner(std::exchange(other.owner, nullptr)) {}
            ~Monitor() { if (owner) owner->monitoring = false; }
        };

        auto warm(Worker& w, Worker::Pool::Creation ticket) -> capy::task<> {
            auto deadline = Clock::now() + std::chrono::milliseconds(w.profile.timeout);
            auto lease = co_await w.create(std::move(ticket), deadline, w.stop_source.get_token(), true);
            if (!lease) w.changed.set();
        }

        auto monitor(Monitor lifetime) -> capy::task<> {
            auto& w = *lifetime.owner;
            while (!w.stopped()) {
                auto prewarm = w.pool.options().min_idle && w.env.prewarm_allowed();
                auto now = Clock::now();
                w.pool.reap(now, prewarm);
                w.buffers.reap(now);
                auto desired = prewarm ? w.pool.prewarm_needed() : 0;
                for (std::size_t i = 0; i < desired && !w.stopped(); ++i) {
                    auto ticket = w.pool.reserve();
                    if (!ticket) break;
                    capy::run_async(w.env.context.get_executor(), w.stop_source.get_token(), [] {},
                        [&w](std::exception_ptr) noexcept { w.stop(); })(warm(w, std::move(*ticket)));
                }
                auto [ec] = co_await corosio::delay(w.pool.options().check_interval);
                if (ec) break;
            }
        }
    }

    auto Worker::start(this Worker& self) -> void {
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
        if (self.http_tunnel) self.http_tunnel->start_reaper();
#endif
        capy::run_async(self.env.context.get_executor(), self.stop_source.get_token(), [] {},
            [&self](std::exception_ptr) noexcept { self.stop(); })(monitor(Monitor(self)));
    }

    class Tunnel {
        Session& session_;
        Worker& worker_;
        bool local_;
        std::stop_source stop_;
        std::optional<Worker::Lease> lease_;
        std::optional<Channel> channel_;
        mutable pro::proxy<TunnelFacade> packet_fallback_;

        auto ensure_packet_fallback(this Tunnel const& self) noexcept -> bool {
            if (self.packet_fallback_) return true;
            auto& worker = self.worker_;
            auto const* decorator = worker.profile.decorator.get();
            if (!decorator || !decorator->only_tcp || self.stop_.stop_requested() || worker.stopped()) return false;
            auto const& factory = decorator->inner;
            try {
                self.packet_fallback_ = worker.detour ? factory.through(self.session_, worker.env.context, *worker.detour, self.local_)
                    : factory.create(self.session_, worker.env.context, self.local_, worker.direct ? worker.env.direct_options : nullptr);
            } catch (...) { return false; }
            return bool(self.packet_fallback_);
        }

        auto start(this Tunnel& self, Target target, Time deadline) -> capy::task<Result> {
            if (self.channel_ || self.lease_ || self.session_.closed || self.stop_.stop_requested())
                co_return Result::failed;
            auto& w = self.worker_;
            Index skip = 0;
            for (unsigned attempt = 0; attempt < 2; ++attempt) {
                bool reused;
                auto acquired = co_await w.acquire(self.stop_, deadline, skip, reused);
                if (!acquired) co_return acquired.error();
                auto& lease = self.lease_.emplace(std::move(*acquired));
                auto& parent = lease.connection();
                auto& channel = self.channel_.emplace(parent.protocol());
                bool opened = co_await channel.open(target, deadline);
                if (self.stop_.stop_requested() || self.session_.closed || Clock::now() >= deadline)
                    co_return failure(deadline);
                if (opened) {
                    parent.record_peer(self.session_, w.mode);
                    co_return Result::connected;
                }
                self.channel_.reset();
                nx_multiplex_attempt info{NX_MULTIPLEX_OPEN, attempt != 0, reused, 0, parent.usable(), 1};
                if (w.stopped() || self.stop_.stop_requested() || self.session_.closed || Clock::now() >= deadline)
                    co_return failure(deadline);
                auto retry = w.profile.api().retry(w.profile.configuration(), &info);
                if (retry == NX_MULTIPLEX_RETIRE) parent.cancel();
                else if (retry != NX_MULTIPLEX_RETRY) break;
                skip = lease.sequence();
                self.lease_.reset();
            }
            co_return failure(deadline);
        }

        static auto fail() -> capy::task<Result> { co_return Result::failed; }

    public:
        Tunnel(Session& s, Worker& w, bool local) : session_(s), worker_(w), local_(local) {}

        auto connect_until(this Tunnel& self, corosio::endpoint ep, Time deadline) -> capy::task<Result> {
            if (!valid_destination(ep)) return fail();
            Target target{.network = NX_TCP, .port = ep.port()};
            if (ep.address().is_v4()) {
                target.family = 4;
                target.length = 4;
                std::ranges::copy(ep.address().to_v4().to_bytes(), target.host);
            } else {
                target.family = 6;
                target.length = 16;
                std::ranges::copy(ep.address().to_v6().to_bytes(), target.host);
            }
            return self.start(target, deadline);
        }

        auto connect_domain(this Tunnel& self, std::string_view domain, std::uint16_t port, Time deadline)
            -> capy::task<Result> {
            if (domain.empty() || domain.size() > 255 || !port) return fail();
            Target target{.network = NX_TCP, .length = static_cast<std::uint8_t>(domain.size()), .port = port};
            std::ranges::copy(domain, target.host);
            return self.start(target, deadline);
        }

        auto packet_transport(this Tunnel const& self) noexcept -> net::PacketTransport {
            if (self.ensure_packet_fallback()) return self.packet_fallback_->packet_transport();
            auto const& profile = self.worker_.profile;
            if (!profile.udp) return {};
            if (profile.decorator) return {net::PacketTransportKind::framed, profile.decorator->transport.framing(), false};
            return {net::PacketTransportKind::framed, profile.handle->framing(),
                    (profile.api().requirements & NX_MULTIPLEX_UOT) != 0};
        }

        auto connect_packets(this Tunnel& self, net::ProxyAddress peer, Time deadline) -> capy::task<Result> {
            auto& worker = self.worker_;
            if (auto const* decorator = worker.profile.decorator.get(); decorator && decorator->only_tcp) {
                if (!self.ensure_packet_fallback()) co_return Result::failed;
                co_return co_await self.packet_fallback_->connect_packets(peer, deadline);
            }
            if (!worker.profile.udp) co_return Result::failed;
            co_return co_await self.start(Target{.network = NX_UDP}, deadline);
        }
        auto connect_packets(this Tunnel& self, Time deadline) -> capy::task<Result> {
            return self.connect_packets(net::ProxyAddress{}, deadline);
        }

        auto cancel(this Tunnel& self) noexcept -> void {
            if (!self.stop_.request_stop()) return;
            if (self.packet_fallback_) self.packet_fallback_->cancel();
            if (self.channel_) {
                self.channel_->cancel();
                if (self.local_) self.session_.client.cancel();
            }
        }

        auto send(this Tunnel& self, Input bytes) -> capy::task<bool> {
            if (self.packet_fallback_) co_return co_await self.packet_fallback_->send(bytes);
            if (!self.channel_ || self.stop_.stop_requested()) co_return false;
            auto ok = co_await self.channel_->send(bytes);
            if (ok) self.session_.touched = Clock::now();
            else self.cancel();
            co_return ok;
        }
        auto read(this Tunnel& self, Bytes bytes) -> capy::task<std::expected<std::size_t, std::string>> {
            if (self.packet_fallback_) co_return co_await self.packet_fallback_->read(bytes);
            if (!self.channel_ || self.stop_.stop_requested()) co_return std::unexpected("stream closed");
            auto n = co_await self.channel_->read(bytes);
            if (!n) {
                self.cancel();
                co_return std::unexpected("multiplexed stream read failed");
            }
            if (*n) self.session_.touched = Clock::now();
            co_return *n;
        }
        auto close_output(this Tunnel& self) -> capy::task<bool> {
            if (self.packet_fallback_) return self.packet_fallback_->close_output();
            return self.channel_ ? self.channel_->close_output() : Session::unavailable_transfer();
        }
        auto upload(this Tunnel& self) -> capy::task<bool> {
            if (self.packet_fallback_) return self.packet_fallback_->upload();
            if (!self.channel_ || self.stop_.stop_requested()) return Session::unavailable_transfer();
            return self.session_.upload_stream(*self.channel_, self.local_);
        }
        auto download(this Tunnel& self) -> capy::task<bool> {
            if (self.packet_fallback_) return self.packet_fallback_->download();
            if (!self.channel_ || self.stop_.stop_requested()) return Session::unavailable_transfer();
            return self.session_.download_stream(*self.channel_, self.local_);
        }
    };

    auto factory(std::unique_ptr<Profile> profile) -> TunnelFactory {
        auto timeout = profile->timeout;
        auto handle = profile->handle;
        auto* decorator = profile->decorator.get();
        auto udp = profile->udp;
        auto factory = transport_workers::make_tunnel_factory(std::move(profile), timeout,
            [](Session& s, Worker& w, Profile const&, bool local) {
                return pro::make_proxy<TunnelFacade, Tunnel>(s, w, local);
            },
            [](Profile& p, Mode mode, OutboundContext const& env, TunnelFactory const* lower, bool direct) {
                return transport_workers::install_worker(p, mode, env, direct,
                    [&](TcpSocketOptions const& socket) -> std::unique_ptr<Worker> {
                        auto worker = std::make_unique<Worker>(p, env, mode, socket, lower, direct);
                        if (!worker->state) return nullptr;
                        worker->start();
                        return worker;
                    });
            });
        factory.plugin_profile = std::move(handle);
        factory.packet_dual_family = udp;
        if (decorator) wrap_lifecycle(factory, *decorator);
        return factory;
    }
}

namespace relay {
    auto make_multiplex_transport(TunnelFactory&& inner, config::MultiplexConfig const& config,
                                  std::string const& library) -> std::expected<TunnelFactory, std::string> {
        auto binding = mux_transport::bind_defaults(library, NX_OUTBOUND, config.padding, config.max_streams,
                                                    config.max_connections, config.wire_version);
        if (!binding) return std::unexpected(std::move(binding.error()));
        nx_destination carrier{};
        if (binding->table->carrier(&carrier) != NX_READY || carrier.network != NX_TCP || carrier.family ||
            !carrier.length || !carrier.port) return std::unexpected("invalid multiplex carrier");
        auto profile = std::make_unique<multiplex::Profile>(nullptr,
            DialTarget{std::string(reinterpret_cast<char const*>(carrier.host), carrier.length), carrier.port, {}},
            inner.timeout_ms, TcpSocketOptions{}, false, bool(binding->table->framing & NX_DATAGRAMS) && !config.only_tcp);
        profile->decorator = std::make_unique<multiplex::Decorator>(multiplex::Decorator{
            std::move(inner), std::move(*binding), config.min_streams, config.only_tcp});
        return multiplex::factory(std::move(profile));
    }

    auto make_multiplex_tcp(plugin::Handle handle, std::string_view host, std::uint16_t port,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms, TcpSocketOptions socket, bool fast_open, bool udp)
        -> std::expected<TunnelFactory, std::string> {
        if (!handle || !handle->multiplex || (handle->multiplex->requirements & NX_MULTIPLEX_TLS) ||
            host.empty() || host.size() > 253 || !port || !timeout_ms || timeout_ms > 3600000 ||
            !socket.valid() || std::ranges::any_of(host, [](unsigned char ch) { return ch < 33 || ch > 126; }))
            return std::unexpected("invalid multiplexed TCP options");
        auto profile = std::make_unique<multiplex::Profile>(std::move(handle),
            DialTarget{std::string(host), port, bootstrap}, timeout_ms, std::move(socket), fast_open, udp);
        return multiplex::factory(std::move(profile));
    }

#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
    auto make_multiplex_tls(
        std::unique_ptr<tcp_proxy_detail::BasicTcpProxyProfile<tcp_proxy_detail::SecureProfile>> p,
        HttpTunnelTransport const* tunnel) -> std::expected<TunnelFactory, std::string> {
        auto profile = std::make_unique<multiplex::Profile>(std::move(p->plugin_profile),
            DialTarget{std::move(p->host), p->port, p->bootstrap}, p->timeout_ms, p->options,
            p->options.tcp_fast_open.value_or(false), p->udp);
        auto& secure = profile->secure.emplace(std::move(*p->tls_profile), std::nullopt);
        if (tunnel) {
            auto compiled = http_tunnel::compile(*tunnel, true, secure.tls.tls.profile().server_name);
            if (!compiled) return std::unexpected(std::move(compiled.error()));
            secure.rpc.emplace(std::move(*compiled));
        }
        return multiplex::factory(std::move(profile));
    }
#endif
}
