// Pooled gRPC carrier for handshake-only and filtered stream protocols.
module relay:setup_grpc;
import std;
import proxy.v5;
import relay.plugin;
import grpc.headers;
import grpc.session;
import grpc.stream;
import grpc.multiplex;
import grpc.multiplex_channel;
import grpc.connection;
import tls.profiles;
import tls.connector;
import net.connection_pool;
import net.datagram_frame;
import capy;
import corosio;
import :types;
import :relay_pool;
import :tunnel_facade;
import :session_interface;
import :internal_decls;
import :transport_helpers;
import :grpc_pool;
import :transport_workers;
import :quic_ech;
import :tcp_proxy_handshake;
import :reality_client;

namespace relay::setup_grpc {
    using Mode = grpc_pool::Mode;
    struct Worker;

    struct Profile {
        std::string host;
        std::uint16_t port;
        plugin::Handle setup;
        bool udp;
        tls_dial::Profile tls;
        grpc::RequestProfile request;
        grpc::ResponsePolicy response;
        grpc::Limits limits;
        std::size_t max_sessions;
        std::optional<std::size_t> bootstrap;
        std::uint32_t timeout_ms;
        TcpSocketOptions options;
        bool fast_open;
        quic_ech::Profile ech;
        WorkerEpoch workers_epoch{};
        std::mutex mutex;
        std::vector<std::unique_ptr<Worker>> physical;
        std::vector<std::unique_ptr<Worker>> layered;
        std::vector<std::unique_ptr<Worker>> fast;
        ~Profile();
    };

    inline auto endpoint_spec(Profile const& p) noexcept -> grpc_pool::EndpointSpec {
        return {p.host, p.port, p.bootstrap, &p.tls, p.request, p.response, p.limits, p.max_sessions, &p.ech};
    }

    struct Worker {
        using Pool = grpc_pool::PoolWorker::Pool;
        grpc_pool::PoolWorker grpc;
        Profile const& profile;
        Worker(OutboundContext const& env, Profile const& p, TunnelFactory const* detour, TcpSocketOptions opts, Mode mode)
            : grpc(env, endpoint_spec(p), detour, std::move(opts), mode), profile(p) {}
        auto environment() const noexcept -> OutboundContext const& { return grpc.environment(); }
        auto stop() noexcept -> void { grpc.stop(); }
        auto reap(bool reset) noexcept -> void { grpc.reap(reset); }
        auto drained() const noexcept -> bool { return grpc.drained(); }
    };
    inline Profile::~Profile() = default;

    inline auto initialize(Profile& profile, Mode mode, OutboundContext const& environment,
                           TunnelFactory const* detour, bool direct) -> bool {
        return transport_workers::install_worker(profile, mode, environment, direct, [&](TcpSocketOptions const& opts) {
            auto w = std::make_unique<Worker>(environment, profile, detour, opts, mode);
            w->grpc.start_reaper();
            return w;
        });
    }

    class Tunnel : protected tcp_proxy_detail::StreamLayer {
        using Pool = Worker::Pool;
        using Rpc = grpc_pool::Connection::Protocol::Stream;
        using Adapted = transport_detail::GrpcByteStream<Rpc>;
        Session& session_;
        Worker& worker_;
        bool relay_local_, ready_ = false;
        std::stop_source stop_;
        std::optional<typename Pool::Lease> lease_;
        std::optional<Rpc> rpc_;
        std::optional<Adapted> adapted_;

        auto start(corosio::endpoint endpoint, bool packets, Clock::time_point deadline,
                   std::string_view domain = {}, net::ProxyAddress const* first = nullptr) -> capy::task<TunnelConnectResult> {
            if (ready_ || lease_ || stop_.stop_requested() || session_.closed || worker_.grpc.stopped)
                co_return TunnelConnectResult::failed;
            struct Guard { Tunnel& owner; bool done = false; ~Guard() { if (!done) owner.cancel(); } } guard{*this};
            if (packets && !worker_.profile.udp) co_return TunnelConnectResult::failed;
            std::uint64_t skip_seq = 0;
            for (int attempt = 0; attempt < 2; ++attempt) {
                bool reused = false;
                auto acquired = co_await worker_.grpc.acquire(stop_, deadline, skip_seq, &reused);
                if (!acquired || session_.closed || stop_.stop_requested())
                    co_return !acquired ? acquired.error()
                        : (Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed);
                lease_.emplace(std::move(*acquired));
                auto& channel = *lease_->connection().protocol();
                auto opened = channel.open();
                if (opened) {
                    rpc_.emplace(channel, *opened);
                    adapted_.emplace(*rpc_, &session_);
                    Exchange handshake(*this, *worker_.profile.setup, *adapted_);
                    auto sent = co_await codec_->connect(endpoint, domain, packets, deadline, stop_.get_token(),
                                                         first, worker_.profile.timeout_ms);
                    if (sent && !session_.closed && !stop_.stop_requested()) {
                        ready_ = true; guard.done = true; co_return TunnelConnectResult::connected;
                    }
                }
                if (attempt == 0 && reused && !session_.closed && !stop_.stop_requested() && Clock::now() < deadline &&
                    (!opened || !lease_->connection().usable() || (rpc_ && rpc_->failure()))) {
                    codec_ = nullptr;
                    if (storage_) storage_->reset();
                    adapted_.reset();
                    if (rpc_) { rpc_->cancel(); rpc_.reset(); }
                    if (!lease_->connection().usable()) lease_->connection().stop();
                    skip_seq = lease_->sequence(); lease_.reset();
                    continue;
                }
                co_return !opened ? TunnelConnectResult::failed
                    : (Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed);
            }
            co_return TunnelConnectResult::failed;
        }
        auto normal() const noexcept -> bool { return rpc_ && rpc_->complete() && !rpc_->failure(); }
    public:
        Tunnel(Session& session, Worker& worker, bool relay_local)
            : session_(session), worker_(worker), relay_local_(relay_local) {}
        auto cancel() noexcept -> void {
            if (normal()) return;
            stop_.request_stop();
            if (codec_) codec_->cancel_wait();
            if (rpc_) rpc_->cancel();
            if (ready_ && relay_local_) session_.client.cancel();
        }
        auto connect_until(corosio::endpoint ep, Clock::time_point dl) -> capy::task<TunnelConnectResult> {
            return start(ep, false, dl);
        }
        auto connect_domain(std::string_view dom, std::uint16_t port, Clock::time_point dl) -> capy::task<TunnelConnectResult> {
            return start(corosio::endpoint(corosio::ipv4_address{}, port), false, dl, dom);
        }
        auto packet_transport() const noexcept -> net::PacketTransport {
            if (!worker_.profile.udp) return {};
            return worker_.profile.setup->packet_transport();
        }
        auto connect_packets(net::ProxyAddress const& first, Clock::time_point dl) -> capy::task<TunnelConnectResult> {
            return start({}, true, dl, {}, &first);
        }
        auto connect_packets(Clock::time_point dl) -> capy::task<TunnelConnectResult> { return start({}, true, dl); }
        auto send(std::span<std::uint8_t const> b) -> capy::task<bool> {
            if (!ready_ || stop_.stop_requested()) co_return false;
            auto ok = codec_ ? co_await codec_->send(b) : co_await adapted_->send(b);
            if (!ok) cancel();
            co_return ok;
        }
        auto read(std::span<std::uint8_t> b) -> capy::task<std::expected<std::size_t, std::string>> {
            if (!ready_ || stop_.stop_requested()) co_return std::unexpected("tunnel closed");
            if (codec_) {
                auto result = co_await codec_->read(b);
                if (!result) cancel();
                co_return result;
            }
            auto r = co_await adapted_->read(b);
            if (!r) { cancel(); co_return std::unexpected("gRPC stream read failed"); }
            co_return *r;
        }
        auto close_output() -> capy::task<bool> {
            if (!ready_ || stop_.stop_requested()) co_return false;
            if (codec_) co_return co_await codec_->close_output();
            co_return co_await adapted_->close_output();
        }
        auto upload() -> capy::task<bool> {
            if (!ready_ || stop_.stop_requested()) return Session::unavailable_transfer();
            if (codec_) return session_.upload_stream(*this, relay_local_);
            return session_.upload_stream(*adapted_, relay_local_);
        }
        auto download() -> capy::task<bool> {
            if (!ready_ || stop_.stop_requested()) return Session::unavailable_transfer();
            if (codec_) return session_.download_stream(*this, relay_local_);
            return session_.download_stream(*adapted_, relay_local_);
        }
    };

    inline auto make_factory(std::unique_ptr<Profile> profile) -> TunnelFactory {
        auto timeout = profile->timeout_ms;
        auto setup = profile->setup;
        auto udp = profile->udp;
        auto factory = transport_workers::make_tunnel_factory(
            std::move(profile), timeout,
            [](Session& session, Worker& worker, Profile const&, bool local) {
                return tcp_proxy_detail::make_stream_tunnel<Tunnel>(worker.profile.setup, session, worker, local);
            },
            &initialize);
        factory.plugin_profile = std::move(setup);
        if (udp) {
            auto packets = factory.plugin_profile->packet_transport();
            factory.packet_fixed_peer = packets.framing.connected;
            factory.packet_dual_family = packets.kind == net::PacketTransportKind::framed && !packets.framing.connected;
        }
        return factory;
    }
}
