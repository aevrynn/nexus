module relay;
import std;
import crypto;
import proxy.v4;
import config;
import tls.fingerprint;
import grpc.headers;
import grpc.session;
import grpc.multiplex;
import grpc.connection;
import net.connection_pool;
import net.operation_token;
import tls.connector;
import tls.profiles;
import tls.byte_stream;
import tls.certificate_trust;
import reality.client;
import vless;
import vless.client_profile;
import vless.corosio_client;
import rulefile;
import platform.ip_address;
import capy;
import corosio;
import :grpc_pool;
import :quic_ech;

namespace relay {
    namespace grpc_vless {
        using Mode = grpc_pool::Mode;
        using Worker = grpc_pool::PoolWorker;

        struct Profile {
            std::string host; std::uint16_t port; vless::UserId user;
            std::optional<tls::ShapedClientProfile> tls;
            std::optional<vless::detail::ClientProfile> reality;
            grpc::RequestProfile request; grpc::ResponsePolicy response;
            grpc::Limits limits; std::size_t max_sessions;
            std::optional<std::size_t> bootstrap; std::uint32_t timeout; TcpSocketOptions options; bool fast_open;
            quic_ech::Profile ech;
            WorkerEpoch workers_epoch{};
            std::mutex mutex;
            std::vector<std::unique_ptr<Worker>> physical;
            std::vector<std::unique_ptr<Worker>> layered;
            std::vector<std::unique_ptr<Worker>> fast;
            ~Profile();
        };
        Profile::~Profile() = default;

        auto build_reality_grpc_hs(void const* ctx, std::uint64_t now, std::uint64_t until, std::int64_t time,
                                   std::shared_ptr<void>& state) -> std::expected<tls::ClientHandshakeIo, std::string> {
            auto const* rp = static_cast<vless::detail::ClientProfile const*>(ctx);
            constexpr std::array<std::string_view, 1> alpn{"h2"};
            std::shared_ptr<reality::ClientVerifyStatus> status;
            auto hs = rp->handshake(now, until, time, alpn, nullptr, &status);
            if (!hs) return std::unexpected(std::move(hs.error()));
            state = std::move(status);
            return std::move(*hs);
        }
        auto verify_reality_grpc_hs(std::shared_ptr<void> const& state) noexcept -> bool {
            if (!state) return false;
            auto const* st = static_cast<reality::ClientVerifyStatus const*>(state.get());
            return st->reality_verified.load(std::memory_order_acquire);
        }

        auto endpoint_spec(Profile const& p) noexcept -> grpc_pool::EndpointSpec {
            grpc_pool::CustomHandshake custom{};
            if (p.reality) custom = {&*p.reality, &build_reality_grpc_hs, &verify_reality_grpc_hs, true};
            return {p.host, p.port, p.bootstrap, p.tls ? &*p.tls : nullptr, p.request, p.response, p.limits, p.max_sessions, &p.ech, custom};
        }

        auto initialize(Profile& profile, Mode mode, OutboundContext const& environment,
                        TunnelFactory const* detour, bool direct) -> bool {
            return grpc_pool::install_worker(profile, mode, environment, direct, [&](TcpSocketOptions const& opts) {
                auto worker = std::make_unique<Worker>(environment, endpoint_spec(profile), detour, opts, mode);
                worker->start_reaper();
                return worker;
            });
        }

        class Tunnel {
            using State = grpc_pool::Connection;
            using Protocol = typename State::Protocol;
            using Rpc = typename Protocol::Stream;
            using Socket = grpc_pool::Node::Socket;
            using Client = vless::detail::TcpClient<Socket, false, Rpc&>;
            using Relay = vless::detail::DuplexRelay<corosio::tcp_socket, Socket, Rpc&>;
            Session& session_; Worker& worker_; Profile const& profile_; bool relay_local_, ready_ = false;
            std::stop_source stop_;
            std::optional<typename Worker::Pool::Lease> lease_;
            std::optional<Rpc> rpc_;
            std::optional<Client> client_;
            std::optional<Relay> relay_;

            auto start(corosio::endpoint destination, bool mux, Clock::time_point deadline,
                       std::string_view domain = {}) -> capy::task<TunnelConnectResult> {
                if (ready_ || lease_ || stop_.stop_requested() || session_.closed || worker_.stopped)
                    co_return TunnelConnectResult::failed;
                struct Guard { Tunnel& owner; bool done = false; ~Guard() { if (!done) owner.cancel(); } } guard{*this};
                vless::TcpRequest request; request.user = profile_.user;
                if (!mux) {
                    request.port = destination.port(); auto address = destination.address();
                    if (!domain.empty()) { request.kind = vless::AddressKind::domain; request.address.assign(domain.begin(), domain.end()); }
                    else if (address.is_v4()) { request.kind = vless::AddressKind::ipv4; auto bytes = address.to_v4().to_bytes(); request.address.assign(bytes.begin(), bytes.end()); }
                    else { request.kind = vless::AddressKind::ipv6; auto bytes = address.to_v6().to_bytes(); request.address.assign(bytes.begin(), bytes.end()); }
                }
                std::uint64_t skip_seq = 0;
                for (int attempt = 0; attempt < 2; ++attempt) {
                    bool reused = false;
                    auto acquired = co_await worker_.acquire(stop_, deadline, skip_seq, &reused);
                    if (!acquired || session_.closed || stop_.stop_requested())
                        co_return !acquired ? acquired.error()
                            : (Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed);
                    lease_.emplace(std::move(*acquired));
                    auto& channel = *lease_->connection().protocol();
                    auto opened = channel.open();
                    if (opened) {
                        rpc_.emplace(channel, *opened);
                        client_.emplace(*rpc_);
                        relay_.emplace(session_.client, *client_, [this] { session_.touched = Clock::now(); }, relay_local_ && !mux);
                        auto sent = mux ? co_await client_->start_mux(request.user, false, deadline) : co_await client_->start(request, deadline);
                        if (sent && !stop_.stop_requested() && !session_.closed) {
                            ready_ = true; guard.done = true; co_return TunnelConnectResult::connected;
                        }
                    }
                    if (attempt == 0 && reused && !stop_.stop_requested() && !session_.closed && Clock::now() < deadline &&
                        (!opened || !lease_->connection().usable() || (rpc_ && rpc_->failure()))) {
                        relay_.reset(); client_.reset();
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
            Tunnel(Session& session, Worker& worker, Profile const& profile, bool local)
                : session_(session), worker_(worker), profile_(profile), relay_local_(local) {}
            auto cancel() noexcept -> void {
                if (normal()) return;
                stop_.request_stop(); if (rpc_) rpc_->cancel(); if (relay_) relay_->cancel();
                if (ready_ && relay_local_) session_.client.cancel();
            }
            auto connect_until(corosio::endpoint endpoint, Clock::time_point deadline) -> capy::task<TunnelConnectResult> { return start(endpoint, false, deadline); }
            auto connect_domain(std::string_view domain, std::uint16_t port, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                return start(corosio::endpoint(corosio::ipv4_address{}, port), false, deadline, domain);
            }
            auto packet_transport() const noexcept -> net::PacketTransport { return {net::PacketTransportKind::xudp}; }
            auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> { return start({}, true, deadline); }
            auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
                if (!ready_ || stop_.stop_requested()) co_return false;
                co_return co_await relay_->write(bytes);
            }
            auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
                if (!ready_ || stop_.stop_requested()) co_return std::unexpected("gRPC VLESS stream closed");
                auto result = co_await relay_->read(bytes);
                if (!result) co_return std::unexpected("gRPC VLESS stream read failed");
                co_return *result;
            }
            auto close_output() -> capy::task<bool> { co_return ready_ && co_await relay_->close_output(); }
            auto upload() -> capy::task<bool> { return ready_ ? relay_->upload({}, session_.traffic_delivery()) : Session::unavailable_transfer(); }
            auto download() -> capy::task<bool> { return ready_ ? relay_->download({}, session_.traffic_delivery()) : Session::unavailable_transfer(); }
        };
    }

    auto make_vless_grpc_factory(std::string_view host, std::uint16_t port, std::string_view uuid, std::string_view server_name, std::string_view ca,
        TlsKeyExchange exchange, std::optional<std::size_t> bootstrap, std::uint32_t timeout, TcpSocketOptions options, GrpcTransport transport, TlsFingerprint fingerprint, std::optional<std::uint16_t> record_size_limit, std::span<std::array<std::uint8_t, 32> const> pins, QuicEchOptions const& ech, bool dns_available, std::optional<Reality> reality)
        -> std::expected<TunnelFactory, std::string> {
        namespace v = grpc_vless;
        if (host.empty() || host.size() > 253 || !port || std::ranges::any_of(host, [](unsigned char c) { return c < 33 || c > 126; }) ||
            !timeout || timeout > 3600000 || !options.valid())
            return std::unexpected("invalid gRPC VLESS options");
        if ((ech.dns || !ech.config_file.empty()) && (reality || fingerprint == TlsFingerprint::tls12))
            return std::unexpected("VLESS ECH requires ordinary TLS 1.3");
        auto ech_profile = quic_ech::Profile::load(ech, server_name, dns_available);
        if (!ech_profile) return std::unexpected(ech_profile.error());
        if (exchange != TlsKeyExchange::x25519 && exchange != TlsKeyExchange::x25519_mlkem768 && exchange != TlsKeyExchange::x25519_mlkem768_only)
            return std::unexpected("invalid TLS key exchange");
        auto secret = rulefile::read_password_file(uuid); if (!secret) return std::unexpected("UUID file: " + secret.error());
        auto user = vless::parse_user_id(*secret);
        crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(secret->data()), secret->size()));
        if (!user) return std::unexpected("invalid UUID");
        constexpr std::array<std::string_view, 1> alpn{"h2"};
        std::optional<tls::ShapedClientProfile> shaped;
        std::optional<vless::detail::ClientProfile> reality_prof;
        if (reality) {
            if (server_name.empty() || !ca.empty() || fingerprint == TlsFingerprint::tls12)
                return std::unexpected("gRPC VLESS Reality requires TLS 1.3, SNI and no CA file");
            auto& rp = reality_prof.emplace();
            rp.host = std::string(host); rp.port = port; rp.user = *user; rp.server_name = std::string(server_name);
            rp.key_exchange = static_cast<config::TlsKeyExchange>(exchange);
            rp.reality = config::VlessOutbound::Reality{reality->public_key, reality->short_id, reality->mldsa65_verify};
            rp.fingerprint = fingerprint; rp.record_size_limit = record_size_limit;
            if (auto sys = tls::load_shared_system_trust_bundle()) rp.anchors = std::move(*sys);
            if (!reality->mldsa65_verify.empty()) {
                auto parsed_m = crypto::Mldsa65Public::from_bytes(reality->mldsa65_verify);
                if (!parsed_m) return std::unexpected("invalid Reality ML-DSA-65 verify key");
                rp.extras.emplace(vless::detail::ClientProfile::Extras{.reality_mldsa65_verify = std::make_shared<crypto::Mldsa65Public>(std::move(*parsed_m))});
            }
            if (auto ok = rp.validate(alpn); !ok) return std::unexpected(ok.error());
        } else {
            auto tls = tls::ClientProfile::load(server_name, ca, exchange == TlsKeyExchange::x25519 ? 0x001d : 0x11ec, exchange == TlsKeyExchange::x25519_mlkem768_only, alpn);
            if (!tls) return std::unexpected(tls.error());
            tls->certificate_pins.assign(pins.begin(), pins.end());
            auto shape = tls::parse_fingerprint(config::tls_fingerprint_name(fingerprint));
            if (!shape) return std::unexpected("invalid TLS fingerprint configuration");
            auto created_shaped = tls::ShapedClientProfile::create(std::move(*tls), *shape, record_size_limit);
            if (!created_shaped) return std::unexpected(created_shaped.error());
            shaped = std::move(*created_shaped);
        }
        std::string default_authority(server_name);
        if (transport.authority.empty()) if (auto ip = platform::parse_ip_address(default_authority); ip && ip->size == 16)
            default_authority = "[" + default_authority + "]";
        auto request = grpc::RequestProfile::create(transport.service_name, transport.authority.empty() ? default_authority : transport.authority, true);
        auto response = transport.response_policy == GrpcTransport::ResponsePolicy::standard ? grpc::ResponsePolicy::standard : grpc::ResponsePolicy::sing_box_lite;
        grpc::Limits limits{transport.input_window, transport.message_bytes, transport.hunk_bytes, transport.output_bytes, transport.output_messages, transport.library_bytes, transport.idle_timeout_ms, transport.ping_timeout_ms, transport.permit_without_stream, transport.effective_max_concurrent_streams(true)};
        if (!request || !grpc::MultiplexSession::create(grpc::Role::client, *request, response, limits))
            return std::unexpected("invalid gRPC TLS/request/limits");
        auto profile = std::make_unique<v::Profile>(std::string(host), port, *user, std::move(shaped), std::move(reality_prof), std::move(*request), response, limits, transport.max_sessions, bootstrap, timeout, options, transport.tcp_fast_open, std::move(*ech_profile));
        return grpc_pool::make_tunnel_factory(
            std::move(profile), timeout,
            [](Session& session, v::Worker& worker, v::Profile const& p, bool local) {
                return pro::make_proxy<TunnelFacade, v::Tunnel>(session, worker, p, local);
            },
            &v::initialize);
    }
}
