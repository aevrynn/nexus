// Private Trojan-over-gRPC multiplexed outbound.
module relay:trojan_grpc;
import std;
import proxy.v4;
import trojan;
import trojan.auth;
import trojan.stream;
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
import net.stream_relay;
import capy;
import corosio;
import :types;
import :relay_pool;
import :tunnel_facade;
import :session_interface;
import :internal_decls;
import :transport_helpers;
import :grpc_pool;
import :quic_ech;

namespace relay::trojan_grpc {
    using Mode = grpc_pool::Mode;
    struct Worker;

    struct Profile {
        std::string host;
        std::uint16_t port;
        trojan::PasswordKey password;
        tls::ShapedClientProfile tls;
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
            : grpc(env, endpoint_spec(p), detour, opts, mode), profile(p) {}
        auto environment() const noexcept -> OutboundContext const& { return grpc.environment(); }
        auto stop() noexcept -> void { grpc.stop(); }
        auto drained() const noexcept -> bool { return grpc.drained(); }
    };
    inline Profile::~Profile() = default;

    inline auto initialize(Profile& profile, Mode mode, OutboundContext const& environment,
                           TunnelFactory const* detour, bool direct) -> bool {
        return grpc_pool::install_worker(profile, mode, environment, direct, [&](TcpSocketOptions const& opts) {
            auto w = std::make_unique<Worker>(environment, profile, detour, opts, mode);
            w->grpc.start_reaper();
            return w;
        });
    }

    class Tunnel {
        using Pool = Worker::Pool;
        using Rpc = grpc_pool::Connection::Protocol::Stream;
        using Adapted = transport_detail::GrpcByteStream<Rpc>;
        using Socket = grpc_pool::Node::Socket;
        using Client = trojan::detail::Client<Socket, Adapted&>;
        Session& session_;
        Worker& worker_;
        bool relay_local_, ready_ = false;
        std::stop_source stop_;
        std::optional<typename Pool::Lease> lease_;
        std::optional<Rpc> rpc_;
        std::optional<Adapted> adapted_;
        std::optional<Client> client_;

        auto start(corosio::endpoint endpoint, bool packets, Clock::time_point deadline,
                   std::string_view domain = {}) -> capy::task<TunnelConnectResult> {
            if (ready_ || lease_ || stop_.stop_requested() || session_.closed || worker_.grpc.stopped)
                co_return TunnelConnectResult::failed;
            struct Guard { Tunnel& owner; bool done = false; ~Guard() { if (!done) owner.cancel(); } } guard{*this};
            trojan::Request request;
            request.command = packets ? trojan::Command::udp : trojan::Command::tcp;
            auto& address = request.destination;
            if (packets) {
                address.family = trojan::Family::ipv4;
                address.length = 4;
            } else {
                address.port = endpoint.port();
                if (!domain.empty()) {
                    if (domain.size() > address.bytes.size()) co_return TunnelConnectResult::failed;
                    address.family = trojan::Family::domain;
                    address.length = static_cast<std::uint8_t>(domain.size());
                    std::ranges::copy(domain, address.bytes.begin());
                } else if (endpoint.address().is_v4()) {
                    address.family = trojan::Family::ipv4;
                    address.length = 4;
                    std::ranges::copy(endpoint.address().to_v4().to_bytes(), address.bytes.begin());
                } else {
                    address.family = trojan::Family::ipv6;
                    address.length = 16;
                    std::ranges::copy(endpoint.address().to_v6().to_bytes(), address.bytes.begin());
                }
            }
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
                    client_.emplace(*adapted_);
                    auto sent = co_await client_->start(worker_.profile.password.view(), request, deadline);
                    if (sent && !session_.closed && !stop_.stop_requested()) {
                        ready_ = true; guard.done = true; co_return TunnelConnectResult::connected;
                    }
                }
                if (attempt == 0 && reused && !session_.closed && !stop_.stop_requested() && Clock::now() < deadline &&
                    (!opened || !lease_->connection().usable() || (rpc_ && rpc_->failure()))) {
                    client_.reset(); adapted_.reset();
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
            if (client_) client_->cancel();
            if (rpc_) rpc_->cancel();
            if (ready_ && relay_local_) session_.client.cancel();
        }
        auto connect_until(corosio::endpoint ep, Clock::time_point dl) -> capy::task<TunnelConnectResult> {
            return start(ep, false, dl);
        }
        auto connect_domain(std::string_view dom, std::uint16_t port, Clock::time_point dl) -> capy::task<TunnelConnectResult> {
            return start(corosio::endpoint(corosio::ipv4_address{}, port), false, dl, dom);
        }
        auto packet_transport() const noexcept -> net::PacketTransport { return {net::PacketTransportKind::framed, trojan::datagram_framing, false}; }
        auto connect_packets(Clock::time_point dl) -> capy::task<TunnelConnectResult> { return start({}, true, dl); }
        auto send(std::span<std::uint8_t const> b) -> capy::task<bool> {
            if (!ready_ || stop_.stop_requested()) co_return false;
            auto ok = co_await client_->send(b);
            if (ok) session_.touched = Clock::now(); else cancel();
            co_return ok;
        }
        auto read(std::span<std::uint8_t> b) -> capy::task<std::expected<std::size_t, std::string>> {
            if (!ready_ || stop_.stop_requested()) co_return std::unexpected("tunnel closed");
            auto r = co_await client_->read(b);
            if (!r) { cancel(); co_return std::unexpected("Trojan gRPC stream read failed"); }
            if (*r) session_.touched = Clock::now();
            co_return *r;
        }
        auto close_output() -> capy::task<bool> {
            if (!ready_ || stop_.stop_requested()) co_return false;
            co_return co_await client_->close_output();
        }
        auto upload() -> capy::task<bool> {
            if (!ready_ || stop_.stop_requested()) co_return false;
            co_return co_await net::stream_relay::upload(net::ByteRelayAdapter{
                session_.client, *client_, [this] { session_.touched = Clock::now(); }, relay_local_, session_.traffic_delivery()});
        }
        auto download() -> capy::task<bool> {
            if (!ready_ || stop_.stop_requested()) co_return false;
            co_return co_await net::stream_relay::download(net::ByteRelayAdapter{
                session_.client, *client_, [this] { session_.touched = Clock::now(); }, relay_local_, session_.traffic_delivery()});
        }
    };

    inline auto make_factory(std::unique_ptr<Profile> profile) -> TunnelFactory {
        auto timeout = profile->timeout_ms;
        return grpc_pool::make_tunnel_factory(
            std::move(profile), timeout,
            [](Session& session, Worker& worker, Profile const&, bool local) {
                return pro::make_proxy<TunnelFacade, Tunnel>(session, worker, local);
            },
            &initialize);
    }
}
