module relay;
import proxy.v4;
import std;
import capy;
import corosio;
import coro.quitter;
import socks5;
import rules;
import http.connect;
import config;
import rulefile;
import vless;
import tls.client_handshake_io;
import tls.application_io;
import tls.corosio_client;
import tls.corosio_application;
import tls.connector;
import vless.corosio_client;
import vless.vision_client;
import vless.client_profile;
import platform.wall_clock;
import net.stream_relay;
import net.tcp_connect;
import net.tcp_fast_open_stream;
import net.unified_stream;
import net.finalmask_tcp;
import quic.ech_config;
import :quic_ech;
import :vless_outbound_common;

namespace relay {
    namespace {
        using Profile = vless::detail::ClientProfile;
        using Mode = tls::detail::TransportMode;
        using vless_out_detail::domain_request;
        using vless_out_detail::fixed_request;
        using vless_out_detail::packet_format;
        using OwnedProfile = vless_out_detail::OwnedVlessProfile;
        using LowerStream = vless_out_detail::DetourStreamAdapter;

        class VlessTunnel {
            using Socket = net::UnifiedStreamSocket;
            using Client = vless::detail::TcpClient<Socket>;
            using Relay = vless::detail::DuplexRelay<io::tcp_socket, Socket>;
            using VisionClient = vless::detail::VisionClient<Socket>;
            using VisionRelay = vless::detail::VisionRelay<io::tcp_socket, Socket>;

            Session& session_;
            io::io_context& context_;
            Profile const& profile_;
            quic_ech::Profile const* ech_ = nullptr;
            Mode mode_;
            DnsSlot local_dns_, ech_dns_;
            std::optional<std::size_t> bootstrap_;
            std::optional<io::endpoint> static_endpoint_;
            bool relay_local_, starting_ = false;
            TcpSocketOptions tcp_options_{};
            LowerConnector lower_{};
            LowerStream lower_stream_{lower_.tunnel};
            std::optional<io::tcp_socket> tcp_;
            std::unique_ptr<net::FastOpenStream> fast_;
            Socket inner_socket_, socket_;
            std::unique_ptr<net::finalmask::TcpMaskStream<Socket>> tcp_mask_;
            std::unique_ptr<tls::detail::ClientConnection<Socket>> owner_;
            std::unique_ptr<Client> client_;
            std::unique_ptr<Relay> relay_;
            std::unique_ptr<VisionClient> vision_client_;
            std::unique_ptr<VisionRelay> vision_relay_;
            std::stop_source stop_;

            auto make_handshake(Clock::time_point deadline, quic::EchConfig const* ech = nullptr) -> std::expected<tls::ClientHandshakeIo, TunnelConnectResult> {
                auto deadline_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline.time_since_epoch()).count();
                auto now = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
                auto seconds = platform::calibrated_wall_seconds();
                if (now < 0 || seconds < 0) return std::unexpected(TunnelConnectResult::failed);
                if (deadline_ms <= now) return std::unexpected(TunnelConnectResult::timeout);
                auto hs = profile_.handshake(static_cast<std::uint64_t>(now), static_cast<std::uint64_t>(deadline_ms), seconds, {}, ech);
                if (!hs) return std::unexpected(mode_ == Mode::layered ? TunnelConnectResult::failed : TunnelConnectResult::retryable);
                return std::move(*hs);
            }
            template<class Underlying>
            auto bind_transport(Underlying& underlying) -> void {
                if (auto fm = profile_.finalmask_tcp(); !fm.empty()) {
                    inner_socket_.bind(underlying);
                    tcp_mask_ = std::make_unique<net::finalmask::TcpMaskStream<Socket>>(inner_socket_, fm);
                    socket_.bind(*tcp_mask_);
                } else {
                    socket_.bind(underlying);
                }
            }
            auto reset_attempt() noexcept -> void {
                client_.reset(); owner_.reset(); socket_.reset(); tcp_mask_.reset(); inner_socket_.reset(); tcp_.reset(); fast_.reset();
            }
            auto connect_tls(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                std::optional<quic::EchConfig> ech;
                if (ech_) {
                    auto resolved_ech = co_await ech_->resolve(session_, context_, ech_dns_, bootstrap_, profile_.port, deadline, quic_ech::Transport::tcp);
                    if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                    if (!resolved_ech) co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                    ech = std::move(*resolved_ech);
                }
                auto const* ech_ptr = ech ? &*ech : nullptr;
                if (mode_ == Mode::layered) {
                    if (!lower_.tunnel && !lower_.factory) co_return TunnelConnectResult::failed;
                    bind_transport(lower_stream_);
                    LowerConnector::Candidates candidates;
                    for (;;) {
                        if (lower_.factory) {
                            auto connected = co_await lower_.connect(session_, deadline, candidates);
                            if (connected != TunnelConnectResult::connected) co_return connected;
                        }
                        auto hs = make_handshake(deadline, ech_ptr);
                        if (!hs) co_return hs.error();
                        owner_ = std::make_unique<tls::detail::ClientConnection<Socket>>(socket_, std::move(*hs));
                        auto connected = co_await owner_->start();
                        if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                        if (connected && profile_.accepts_alpn(owner_->negotiated())) {
                            if (!profile_.transport) co_return TunnelConnectResult::connected;
                            client_ = std::make_unique<Client>(*owner_->application());
                            auto upgraded = co_await client_->upgrade(*profile_.transport, deadline);
                            if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                            if (upgraded) co_return TunnelConnectResult::connected;
                        }
                        auto timed_out = Clock::now() >= deadline || (!connected && connected.error() == tls::detail::AsyncHandshakeError::timeout);
                        client_.reset(); owner_.reset();
                        if (timed_out) co_return TunnelConnectResult::timeout;
                        if (!lower_.retry()) co_return TunnelConnectResult::failed;
                    }
                }
                std::optional<std::vector<io::endpoint>> resolved;
                std::span<io::endpoint const> candidates;
                std::array<io::endpoint, 1> static_arr{};
                if (static_endpoint_ && !bootstrap_) {
                    if (mode_ == Mode::fast_open) {
                        resolved.emplace(1, *static_endpoint_);
                        candidates = *resolved;
                    } else {
                        static_arr[0] = *static_endpoint_;
                        candidates = static_arr;
                    }
                } else {
                    resolved = bootstrap_
                        ? co_await resolve_bootstrap_owned(session_, context_, local_dns_, *bootstrap_, profile_.host, profile_.port, deadline)
                        : co_await resolve_local_owned(session_, context_, local_dns_, profile_.host, profile_.port, deadline);
                    if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                    if (!resolved || resolved->empty() || resolved->size() > 64)
                        co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
                    candidates = *resolved;
                }
                if (mode_ == Mode::fast_open) {
                    auto hs = make_handshake(deadline, ech_ptr);
                    if (!hs) co_return TunnelConnectResult::failed;
                    fast_ = std::make_unique<net::FastOpenStream>(context_, std::move(*resolved), deadline, tcp_options_);
                    bind_transport(*fast_);
                    owner_ = std::make_unique<tls::detail::ClientConnection<Socket>>(socket_, std::move(*hs));
                    auto connected = co_await owner_->start();
                    if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                    if (!connected || !profile_.accepts_alpn(owner_->negotiated()))
                        co_return (!connected && connected.error() == tls::detail::AsyncHandshakeError::timeout) || Clock::now() >= deadline
                            ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                    co_return TunnelConnectResult::connected;
                }
                for (auto const& endpoint : candidates) {
                    if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                    if (!valid_destination(endpoint)) continue;
                    auto hs = make_handshake(deadline, ech_ptr);
                    if (!hs) co_return hs.error();
                    tcp_.emplace(context_);
                    bool prep_failed = false; std::error_code error;
                    if (tcp_options_.binding.network) {
                        auto cand = net::connect_tcp_candidates(*tcp_, std::array{endpoint},
                            [](auto const&, auto const&) { return true; }, tcp_options_, prep_failed, deadline);
                        auto [res, sel] = co_await corosio::timeout(std::move(cand), deadline);
                        (void)sel; error = res;
                    } else {
                        if (tcp_options_.configured() && net::prepare_tcp_socket(*tcp_, endpoint, tcp_options_, deadline)) {
                            tcp_.reset(); co_return TunnelConnectResult::failed;
                        }
                        auto [res] = co_await corosio::timeout(tcp_->connect(endpoint), deadline);
                        error = res;
                    }
                    if (stop_.stop_requested() || session_.closed) { reset_attempt(); co_return TunnelConnectResult::failed; }
                    if (error || Clock::now() >= deadline) {
                        bool timed_out = capy::is_timeout(error) || Clock::now() >= deadline;
                        reset_attempt();
                        if (prep_failed) co_return TunnelConnectResult::failed;
                        if (timed_out) co_return TunnelConnectResult::timeout;
                        continue;
                    }
                    platform::tune_tcp_low_latency(tcp_->native_handle());
                    bind_transport(*tcp_);
                    owner_ = std::make_unique<tls::detail::ClientConnection<Socket>>(socket_, std::move(*hs));
                    auto connected = co_await owner_->start();
                    if (stop_.stop_requested() || session_.closed) { reset_attempt(); co_return TunnelConnectResult::failed; }
                    if (!connected) {
                        bool timed_out = connected.error() == tls::detail::AsyncHandshakeError::timeout;
                        reset_attempt();
                        if (timed_out) co_return TunnelConnectResult::timeout;
                        continue;
                    }
                    if (!profile_.accepts_alpn(owner_->negotiated())) { reset_attempt(); continue; }
                    if (profile_.transport) {
                        client_ = std::make_unique<Client>(*owner_->application());
                        auto upgraded = co_await client_->upgrade(*profile_.transport, deadline);
                        if (stop_.stop_requested() || session_.closed) { reset_attempt(); co_return TunnelConnectResult::failed; }
                        if (!upgraded) {
                            bool timed_out = Clock::now() >= deadline;
                            reset_attempt();
                            if (timed_out) co_return TunnelConnectResult::timeout;
                            continue;
                        }
                    }
                    co_return TunnelConnectResult::connected;
                }
                co_return TunnelConnectResult::retryable;
            }
            auto start(io::endpoint destination, bool mux, Clock::time_point deadline,
                       std::optional<vless::TcpRequest> fixed = {}) -> coro::quitter<TunnelConnectResult> {
                if (starting_ || relay_ || vision_relay_ || stop_.stop_requested() || session_.closed)
                    co_return TunnelConnectResult::failed;
                if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                starting_ = true;
                struct Guard { VlessTunnel& owner; bool done = false; ~Guard() { owner.starting_ = false; if (!done && owner.mode_ != Mode::physical) owner.cancel(); } } guard{*this};
                auto ready = co_await connect_tls(deadline);
                if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                if (ready != TunnelConnectResult::connected) co_return ready;
                auto* connection = owner_->application();
                if (!connection) co_return TunnelConnectResult::failed;
#ifdef NEXUS_ENABLE_KTLS
                if (!profile_.vision && !profile_.transport && mode_ != Mode::layered)
                    (void)connection->try_enable_ktls();
#endif
                vless::TcpRequest request; request.user = profile_.user;
                if (!mux && !fixed) {
                    request.port = destination.port(); auto address = destination.address();
                    if (address.is_v4()) { request.kind = vless::AddressKind::ipv4; auto bytes = address.to_v4().to_bytes(); request.address.assign(bytes.begin(), bytes.end()); }
                    else { request.kind = vless::AddressKind::ipv6; auto bytes = address.to_v6().to_bytes(); request.address.assign(bytes.begin(), bytes.end()); }
                }
                if (profile_.vision) {
                    vision_client_ = std::make_unique<VisionClient>(socket_, *connection, profile_.user);
                    vision_relay_ = std::make_unique<VisionRelay>(session_.client, *vision_client_, [this] { session_.touched = Clock::now(); }, relay_local_ && !mux);
                    auto started = mux ? co_await vision_client_->start_mux(deadline) : co_await vision_client_->start(fixed ? *fixed : request, deadline);
                    if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                    if (!started) co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                    guard.done = true; co_return TunnelConnectResult::connected;
                }
                if (!client_) {
                    client_ = std::make_unique<Client>(*connection);
                    if (profile_.transport) {
                        auto upgraded = co_await client_->upgrade(*profile_.transport, deadline);
                        if (!upgraded || stop_.stop_requested() || session_.closed)
                            co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                    }
                }
                auto sent = mux && !fixed ? co_await client_->start_datagrams(profile_.user, profile_.packetaddr, deadline)
                                          : co_await client_->start(fixed ? *fixed : request, deadline);
                if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                if (!sent) co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                relay_ = std::make_unique<Relay>(session_.client, *connection, *client_, [this] { session_.touched = Clock::now(); }, relay_local_ && !mux);
                guard.done = true; co_return TunnelConnectResult::connected;
            }

        public:
            VlessTunnel(Session& session, io::io_context& context, Profile const& profile,
                        std::optional<std::size_t> bootstrap, bool relay_local,
                        TcpSocketOptions const& options, bool fast_open, std::optional<io::endpoint> static_endpoint = {},
                        quic_ech::Profile const* ech = nullptr)
                : session_(session), context_(context), profile_(profile), ech_(ech),
                  mode_(fast_open ? Mode::fast_open : Mode::physical),
                  bootstrap_(bootstrap), static_endpoint_(static_endpoint), relay_local_(relay_local), tcp_options_(options) {}
            VlessTunnel(Session& session, pro::proxy<TunnelFacade>&& lower, Profile const& profile)
                : session_(session), context_(static_cast<io::io_context&>(session.client.context())), profile_(profile), mode_(Mode::layered),
                  relay_local_(true), lower_{std::move(lower)} {}
            VlessTunnel(Session& session, io::io_context& context, TunnelFactory const& detour, Profile const& profile,
                        std::optional<std::size_t> bootstrap, bool relay_local,
                        quic_ech::Profile const* ech = nullptr)
                : session_(session), context_(context), profile_(profile), ech_(ech), mode_(Mode::layered),
                  bootstrap_(bootstrap), relay_local_(relay_local),
                  lower_{{}, &context, &detour, profile.host, profile.port, bootstrap} {}
            auto cancel() noexcept -> void {
                stop_.request_stop(); local_dns_.cancel(); ech_dns_.cancel();
                if (relay_) relay_->cancel();
                if (vision_relay_) vision_relay_->cancel();
                if (client_) client_->cancel();
                if (owner_) owner_->cancel();
                if (tcp_mask_) tcp_mask_->cancel();
                if (tcp_) tcp_->cancel();
                if (fast_) fast_->cancel();
                lower_.cancel();
            }
            auto connect_until(io::endpoint destination, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                co_return co_await capy::run(stop_.get_token())(start(destination, false, deadline));
            }
            auto connect_domain(std::string_view domain, std::uint16_t port, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                co_return co_await capy::run(stop_.get_token())(start({}, false, deadline, domain_request(profile_, domain, port)));
            }
            auto packet_transport() const noexcept -> net::PacketTransport { return packet_format(profile_); }
            auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                if (profile_.fixed_udp) co_return TunnelConnectResult::failed;
                co_return co_await capy::run(stop_.get_token())(start({}, true, deadline));
            }
            auto connect_packets(net::ProxyAddress const& peer, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                if (!profile_.fixed_udp) co_return co_await connect_packets(deadline);
                auto request = fixed_request(profile_, peer);
                if (!request) co_return TunnelConnectResult::failed;
                co_return co_await capy::run(stop_.get_token())(start({}, true, deadline, std::move(request)));
            }
            auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
                if ((!relay_ && !vision_relay_) || stop_.stop_requested()) co_return false;
                if (bytes.empty()) co_return true;
                if (vision_relay_) co_return co_await vision_relay_->write(bytes);
                co_return co_await relay_->write(bytes);
            }
            auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
                if ((!relay_ && !vision_relay_) || stop_.stop_requested()) co_return std::unexpected("tunnel closed");
                auto result = vision_relay_ ? co_await vision_relay_->read(bytes) : co_await relay_->read(bytes);
                if (!result) co_return std::unexpected("tunnel read failed");
                co_return *result;
            }
            auto close_output() -> capy::task<bool> {
                if (vision_relay_) co_return co_await vision_relay_->close_output();
                if (!relay_) co_return false;
                co_return co_await relay_->close_output();
            }
            auto upload() -> capy::task<bool> {
                if (vision_relay_) co_return co_await vision_relay_->upload({}, session_.traffic_delivery());
                if (!relay_) co_return false;
                co_return co_await relay_->upload({}, session_.traffic_delivery());
            }
            auto download() -> capy::task<bool> {
                if (vision_relay_) co_return co_await vision_relay_->download({}, session_.traffic_delivery());
                if (!relay_) co_return false;
                co_return co_await relay_->download({}, session_.traffic_delivery());
            }
        };
    }

    auto make_vless_enc_layer_factory(vless::detail::ClientProfile&&, std::uint32_t) -> TunnelLayerFactory;
    auto make_vless_enc_factory(vless::detail::ClientProfile&&, std::optional<std::size_t>, std::uint32_t,
                                TcpSocketOptions const&, bool, bool, bool, quic_ech::Profile&&) -> TunnelFactory;

    auto make_vless_layer_factory(std::string_view uuid_file,
                          std::string_view server_name, std::string_view ca_file, TlsKeyExchange key_exchange,
                          std::optional<Reality> reality, bool vision, std::uint32_t timeout_ms, std::optional<HttpUpgradeTransport> transport, std::optional<GrpcTransport> grpc, TlsFingerprint fingerprint, std::optional<std::uint16_t> record_size_limit, std::string_view encryption)
        -> std::expected<TunnelLayerFactory, std::string> {
        if (grpc) return std::unexpected("gRPC preconnected layer requires a retained connection worker");
        if (!timeout_ms || timeout_ms > 3600000) return std::unexpected("invalid VLESS timeout");
        if (key_exchange != TlsKeyExchange::x25519 && key_exchange != TlsKeyExchange::x25519_mlkem768 && key_exchange != TlsKeyExchange::x25519_mlkem768_only)
            return std::unexpected("invalid TLS key exchange");
        auto group = key_exchange == TlsKeyExchange::x25519 ? config::TlsKeyExchange::x25519 :
            key_exchange == TlsKeyExchange::x25519_mlkem768 ? config::TlsKeyExchange::x25519_mlkem768 : config::TlsKeyExchange::x25519_mlkem768_only;
        config::VlessOutbound config{"layer", 1, uuid_file, std::string(server_name), ca_file};
        config.key_exchange = group;
        config.vision = vision; config.transport = std::move(transport); config.fingerprint = fingerprint; config.record_size_limit = record_size_limit;
        config.encryption.assign(encryption);
        if (reality) config.reality = config::VlessOutbound::Reality{reality->public_key, reality->short_id, reality->mldsa65_verify};
        auto profile = Profile::load(config); if (!profile) return std::unexpected(profile.error());
        if (profile->encryption_context()) return make_vless_enc_layer_factory(std::move(*profile), timeout_ms);
        auto shared = std::make_unique<OwnedProfile>(std::move(*profile), std::nullopt, timeout_ms);
        return TunnelLayerFactory{[profile = std::move(shared)](Session& session, pro::proxy<TunnelFacade>&& lower) {
            if (!lower) return pro::proxy<TunnelFacade>{};
            return pro::make_proxy<TunnelFacade, VlessTunnel>(session, std::move(lower), profile->value);
        }};
    }

    auto make_vless_factory(std::string_view host, std::uint16_t port, std::string_view uuid_file,
                            std::string_view server_name, std::string_view ca_file, TlsKeyExchange key_exchange, std::optional<std::size_t> bootstrap, std::optional<Reality> reality, bool vision, std::uint32_t timeout_ms, TcpSocketOptions tcp_options, std::optional<HttpUpgradeTransport> transport, std::optional<GrpcTransport> grpc, bool fast_open, TlsFingerprint fingerprint, std::optional<std::uint16_t> record_size_limit, bool packetaddr, bool fixed_udp, std::span<std::array<std::uint8_t, 32> const> pins, QuicEchOptions const& ech, bool dns_available, config::OutboundTlsFragment const& tls_fragment, std::span<std::string const> alpn, std::string_view encryption, std::optional<net::finalmask::Config> finalmask)
        -> std::expected<TunnelFactory, std::string> {
        if (packetaddr && fixed_udp) return std::unexpected("conflicting VLESS packet encodings");
        if ((packetaddr || fixed_udp) && (vision || grpc))
            return std::unexpected("VLESS packetaddr and fixed UDP require non-Vision TCP or HTTPUpgrade");
        if (grpc) {
            if (!encryption.empty() && encryption != "none") return std::unexpected("VLESS encryption cannot be combined with gRPC");
            if (transport || vision || reality) return std::unexpected("gRPC requires ordinary VLESS TLS and one transport");
            if (fast_open) grpc->tcp_fast_open = true;
#ifdef NEXUS_ENABLE_GRPC_VLESS
            return make_vless_grpc_factory(host, port, uuid_file, server_name, ca_file, key_exchange, bootstrap, timeout_ms, tcp_options, std::move(*grpc), fingerprint, record_size_limit, pins, ech, dns_available);
#else
            return std::unexpected("gRPC VLESS transport is not available in this build");
#endif
        }
        if ((ech.dns || !ech.config_file.empty()) && (reality || fingerprint == TlsFingerprint::tls12))
            return std::unexpected("VLESS ECH requires ordinary TLS 1.3");
        auto ech_profile = quic_ech::Profile::load(ech, server_name, dns_available);
        if (!ech_profile) return std::unexpected(ech_profile.error());
        if (!timeout_ms || timeout_ms > 3600000) return std::unexpected("invalid connect timeout");
        if (!tcp_options.valid()) return std::unexpected("invalid TCP socket options");
        if (key_exchange != TlsKeyExchange::x25519 && key_exchange != TlsKeyExchange::x25519_mlkem768 && key_exchange != TlsKeyExchange::x25519_mlkem768_only)
            return std::unexpected("invalid TLS key exchange");
        auto group = key_exchange == TlsKeyExchange::x25519 ? config::TlsKeyExchange::x25519 :
            key_exchange == TlsKeyExchange::x25519_mlkem768 ? config::TlsKeyExchange::x25519_mlkem768 : config::TlsKeyExchange::x25519_mlkem768_only;
        config::VlessOutbound config{std::string(host), port, uuid_file, std::string(server_name), ca_file};
        config.key_exchange = group;
        config.vision = vision; config.transport = std::move(transport); config.fingerprint = fingerprint; config.record_size_limit = record_size_limit;
        config.encryption.assign(encryption);
        if (finalmask && !finalmask->empty()) config.finalmask.emplace(std::move(*finalmask));
        if (reality) config.reality = config::VlessOutbound::Reality{reality->public_key, reality->short_id, reality->mldsa65_verify};
        config.packetaddr = packetaddr; config.fixed_udp = fixed_udp;
        if (!pins.empty() || !alpn.empty() || tls_fragment.enabled || tls_fragment.record_fragment) {
            auto& ex = config.mutable_tls_extras();
            ex.certificate_sha256.assign(pins.begin(), pins.end());
            ex.tls_fragment = tls_fragment;
            ex.alpn.assign(alpn.begin(), alpn.end());
        }
        auto profile = Profile::load(config);
        if (!profile) return std::unexpected(profile.error());
        if (profile->encryption_context())
            return make_vless_enc_factory(std::move(*profile), bootstrap, timeout_ms, tcp_options, fast_open, packetaddr, fixed_udp, std::move(*ech_profile));
        auto shared = std::make_unique<OwnedProfile>(std::move(*profile), bootstrap, timeout_ms, tcp_options, std::move(*ech_profile));
        auto* layer_profile = shared.get();
        auto factory = TunnelFactory{[profile = std::move(shared), fast_open](Session& session, io::io_context& context, bool relay_local, TcpSocketOptions const* inherited) -> pro::proxy<TunnelFacade> {
            if (profile->timeout_ms > 10000)
                session.handshake_deadline = std::max(session.handshake_deadline, session.started + std::chrono::milliseconds(profile->timeout_ms) + std::chrono::seconds(1));
            bool tfo = inherited ? inherited->tcp_fast_open.value_or(false) : fast_open;
            auto boot = profile->bootstrap();
            return pro::make_proxy<TunnelFacade, VlessTunnel>(session, context, profile->value, boot,
                relay_local, inherited ? *inherited : profile->effective_tcp_options(), tfo,
                boot ? std::nullopt : parse_static_endpoint(profile->value.host, profile->value.port), profile->ech.get());
        }, timeout_ms, [layer_profile](Session& session, io::io_context& context, TunnelFactory const& detour, bool relay_local) {
            return pro::make_proxy<TunnelFacade, VlessTunnel>(session, context, detour, layer_profile->value,
                layer_profile->bootstrap(), relay_local, layer_profile->ech.get());
        }, std::nullopt, tcp_options.configured() || fast_open};
        factory.packet_dual_family = packetaddr; factory.packet_fixed_peer = fixed_udp;
        factory.pinned_egress = PinnedEgress::from(tcp_options.binding); return factory;
    }
    auto begin_vless_load_cache() noexcept -> void* { return new (std::nothrow) Profile::LoadScope(); }
    auto end_vless_load_cache(void* p) noexcept -> void { delete static_cast<Profile::LoadScope*>(p); }
}
