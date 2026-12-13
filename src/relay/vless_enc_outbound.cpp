module relay;
import proxy.v4;
import std;
import capy;
import corosio;
import coro.quitter;
import config;
import vless;
import vless.client_profile;
import vless.corosio_client;
import vless.encryption_handshake;
import tls.client_handshake_io;
import tls.corosio_client;
import tls.corosio_application;
import tls.byte_stream;
import tls.connector;
import websocket.stream;
import httpupgrade;
import httpupgrade.stream;
import platform.wall_clock;
import net.socket_stream;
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
        using Socket = net::UnifiedStreamSocket;
        using vless_out_detail::domain_request;
        using vless_out_detail::fixed_request;
        using vless_out_detail::packet_format;
        using OwnedEncProfile = vless_out_detail::OwnedVlessProfile;
        using EncDetourStream = vless_out_detail::DetourStreamAdapter;
        inline auto enc_domain_request(Profile const& p, std::string_view d, std::uint16_t port) { return domain_request(p, d, port); }
        inline auto enc_fixed_request(Profile const& p, net::ProxyAddress const& peer) { return fixed_request(p, peer); }
        inline auto enc_packet_format(Profile const& p) noexcept { return packet_format(p); }

        struct EncLower {
            net::SocketByteStream<Socket>* raw = nullptr;
            websocket::VlessByteStream<Socket>* tls = nullptr;
            auto cancel() noexcept -> void {
                if (tls) tls->cancel();
                else if (raw) raw->cancel();
            }
            auto read(std::span<std::uint8_t> out, tls::detail::ApplicationDeadline dl = {})
                -> capy::task<std::expected<std::size_t, tls::detail::ByteStreamError>> {
                if (tls) co_return co_await tls->read(out, dl);
                if (!raw) co_return std::unexpected(tls::detail::ByteStreamError::state);
                auto r = co_await raw->read(out, dl);
                if (!r) co_return std::unexpected(r.error() == std::make_error_code(std::errc::timed_out)
                    ? tls::detail::ByteStreamError::timeout : tls::detail::ByteStreamError::io);
                co_return *r;
            }
            auto send(std::span<std::uint8_t const> in, tls::detail::ApplicationDeadline dl = {}) -> capy::task<bool> {
                if (tls) co_return co_await tls->send(in, dl);
                if (!raw) co_return false;
                co_return co_await raw->send(in, dl);
            }
            auto close_output(tls::detail::ApplicationDeadline dl = {}) -> capy::task<bool> {
                if (tls) co_return co_await tls->close_output(dl);
                if (!raw) co_return false;
                co_return co_await raw->close_output(dl);
            }
        };

        class VlessEncTunnel {
            using EncStream = vless::encryption::EncryptedStream<EncLower>;
            using Client = vless::detail::TcpClient<Socket, false, EncStream&>;
            using Relay = vless::detail::DuplexRelay<io::tcp_socket, Socket, EncStream&>;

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
            EncDetourStream lower_stream_{lower_.tunnel};
            std::optional<io::tcp_socket> tcp_;
            std::unique_ptr<net::FastOpenStream> fast_;
            Socket inner_socket_, socket_;
            std::unique_ptr<net::finalmask::TcpMaskStream<Socket>> tcp_mask_;
            std::unique_ptr<tls::detail::ClientConnection<Socket>> owner_;
            std::optional<net::SocketByteStream<Socket>> raw_stream_;
            std::unique_ptr<websocket::VlessByteStream<Socket>> tls_stream_;
            EncLower enc_lower_{};
            std::optional<EncStream> enc_stream_;
            std::unique_ptr<Client> client_;
            std::unique_ptr<Relay> relay_;
            std::stop_source stop_;

            auto make_handshake(Clock::time_point deadline, quic::EchConfig const* ech = nullptr)
                -> std::expected<tls::ClientHandshakeIo, TunnelConnectResult> {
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
                relay_.reset(); client_.reset(); enc_stream_.reset(); enc_lower_ = {};
                tls_stream_.reset(); raw_stream_.reset(); owner_.reset(); socket_.reset(); tcp_mask_.reset(); inner_socket_.reset(); tcp_.reset(); fast_.reset();
            }

            auto negotiate_layers(Clock::time_point deadline, quic::EchConfig const* ech_ptr) -> capy::task<TunnelConnectResult> {
                if (profile_.has_tls) {
                    auto hs = make_handshake(deadline, ech_ptr);
                    if (!hs) co_return hs.error();
                    owner_ = std::make_unique<tls::detail::ClientConnection<Socket>>(socket_, std::move(*hs));
                    auto connected = co_await owner_->start();
                    if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                    if (!connected) co_return connected.error() == tls::detail::AsyncHandshakeError::timeout ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
                    if (!profile_.accepts_alpn(owner_->negotiated()) || !owner_->application()) co_return TunnelConnectResult::retryable;
                    tls_stream_ = std::make_unique<websocket::VlessByteStream<Socket>>(*owner_->application());
                    if (profile_.transport) {
                        if (profile_.transport->websocket()) {
                            auto up = co_await tls_stream_->activate_websocket(*profile_.transport, deadline);
                            if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                            if (!up) co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
                        } else {
                            auto up = co_await httpupgrade::connect(*tls_stream_, *profile_.transport, deadline);
                            if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                            if (!up || !tls_stream_->prepend_owned(std::move(up->unread)))
                                co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
                        }
                    }
                    enc_lower_ = {nullptr, tls_stream_.get()};
                } else {
                    raw_stream_.emplace(socket_);
                    enc_lower_ = {&*raw_stream_, nullptr};
                }
                auto enc_ctx = profile_.encryption_context();
                auto enc_res = co_await vless::encryption::client_handshake(enc_ctx, enc_lower_, deadline, &context_);
                if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                if (!enc_res) co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
                enc_stream_.emplace(std::move(*enc_res));
                co_return TunnelConnectResult::connected;
            }

            auto connect_transport(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                std::optional<quic::EchConfig> ech;
                if (profile_.has_tls && ech_) {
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
                        auto res = co_await negotiate_layers(deadline, ech_ptr);
                        if (res == TunnelConnectResult::connected) co_return res;
                        auto timed_out = res == TunnelConnectResult::timeout || Clock::now() >= deadline;
                        enc_stream_.reset(); enc_lower_ = {}; tls_stream_.reset(); raw_stream_.reset(); owner_.reset();
                        if (timed_out) co_return TunnelConnectResult::timeout;
                        if (!lower_.retry()) co_return TunnelConnectResult::failed;
                    }
                }
                std::optional<std::vector<io::endpoint>> resolved;
                std::span<io::endpoint const> candidates;
                std::array<io::endpoint, 1> static_arr{};
                if (static_endpoint_ && !bootstrap_) {
                    if (mode_ == Mode::fast_open) { resolved.emplace(1, *static_endpoint_); candidates = *resolved; }
                    else { static_arr[0] = *static_endpoint_; candidates = static_arr; }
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
                    fast_ = std::make_unique<net::FastOpenStream>(context_, std::move(*resolved), deadline, tcp_options_);
                    bind_transport(*fast_);
                    auto res = co_await negotiate_layers(deadline, ech_ptr);
                    co_return res == TunnelConnectResult::connected ? res
                        : (res == TunnelConnectResult::timeout || Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed);
                }
                for (auto const& endpoint : candidates) {
                    if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                    if (!valid_destination(endpoint)) continue;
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
                    auto res = co_await negotiate_layers(deadline, ech_ptr);
                    if (res == TunnelConnectResult::connected) co_return res;
                    reset_attempt();
                    if (res == TunnelConnectResult::timeout || Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                    if (res == TunnelConnectResult::failed) co_return TunnelConnectResult::failed;
                }
                co_return TunnelConnectResult::retryable;
            }

            auto start(io::endpoint destination, bool mux, Clock::time_point deadline,
                       std::optional<vless::TcpRequest> fixed = {}) -> coro::quitter<TunnelConnectResult> {
                if (starting_ || relay_ || stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                starting_ = true;
                struct Guard { VlessEncTunnel& owner; bool done = false; ~Guard() { owner.starting_ = false; if (!done && owner.mode_ != Mode::physical) owner.cancel(); } } guard{*this};
                auto ready = co_await connect_transport(deadline);
                if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                if (ready != TunnelConnectResult::connected || !enc_stream_) co_return ready;
                vless::TcpRequest request; request.user = profile_.user;
                if (!mux && !fixed) {
                    request.port = destination.port(); auto address = destination.address();
                    if (address.is_v4()) { request.kind = vless::AddressKind::ipv4; auto bytes = address.to_v4().to_bytes(); request.address.assign(bytes.begin(), bytes.end()); }
                    else { request.kind = vless::AddressKind::ipv6; auto bytes = address.to_v6().to_bytes(); request.address.assign(bytes.begin(), bytes.end()); }
                }
                client_ = std::make_unique<Client>(*enc_stream_);
                auto sent = mux && !fixed ? co_await client_->start_datagrams(profile_.user, profile_.packetaddr, deadline)
                                          : co_await client_->start(fixed ? *fixed : request, deadline);
                if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                if (!sent) co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                relay_ = std::make_unique<Relay>(session_.client, *client_, [this] { session_.touched = Clock::now(); }, relay_local_ && !mux);
                guard.done = true; co_return TunnelConnectResult::connected;
            }

        public:
            VlessEncTunnel(Session& session, io::io_context& context, Profile const& profile,
                           std::optional<std::size_t> bootstrap, bool relay_local, TcpSocketOptions const& options,
                           bool fast_open, std::optional<io::endpoint> static_endpoint = {}, quic_ech::Profile const* ech = nullptr)
                : session_(session), context_(context), profile_(profile), ech_(ech),
                  mode_(fast_open ? Mode::fast_open : Mode::physical),
                  bootstrap_(bootstrap), static_endpoint_(static_endpoint), relay_local_(relay_local), tcp_options_(options) {}
            VlessEncTunnel(Session& session, pro::proxy<TunnelFacade>&& lower, Profile const& profile)
                : session_(session), context_(static_cast<io::io_context&>(session.client.context())), profile_(profile), mode_(Mode::layered),
                  relay_local_(true), lower_{std::move(lower)} {}
            VlessEncTunnel(Session& session, io::io_context& context, TunnelFactory const& detour, Profile const& profile,
                           std::optional<std::size_t> bootstrap, bool relay_local, quic_ech::Profile const* ech = nullptr)
                : session_(session), context_(context), profile_(profile), ech_(ech), mode_(Mode::layered),
                  bootstrap_(bootstrap), relay_local_(relay_local),
                  lower_{{}, &context, &detour, profile.host, profile.port, bootstrap} {}

            auto cancel() noexcept -> void {
                stop_.request_stop(); local_dns_.cancel(); ech_dns_.cancel();
                if (relay_) relay_->cancel();
                if (client_) client_->cancel();
                if (enc_stream_) enc_stream_->cancel();
                if (tls_stream_) tls_stream_->cancel();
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
                co_return co_await capy::run(stop_.get_token())(start({}, false, deadline, enc_domain_request(profile_, domain, port)));
            }
            auto packet_transport() const noexcept -> net::PacketTransport { return enc_packet_format(profile_); }
            auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                if (profile_.fixed_udp) co_return TunnelConnectResult::failed;
                co_return co_await capy::run(stop_.get_token())(start({}, true, deadline));
            }
            auto connect_packets(net::ProxyAddress const& peer, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                if (!profile_.fixed_udp) co_return co_await connect_packets(deadline);
                auto request = enc_fixed_request(profile_, peer);
                if (!request) co_return TunnelConnectResult::failed;
                co_return co_await capy::run(stop_.get_token())(start({}, true, deadline, std::move(request)));
            }
            auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
                if (!relay_ || stop_.stop_requested()) co_return false;
                co_return bytes.empty() ? true : co_await relay_->write(bytes);
            }
            auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
                if (!relay_ || stop_.stop_requested()) co_return std::unexpected("tunnel closed");
                auto result = co_await relay_->read(bytes);
                if (!result) co_return std::unexpected("tunnel read failed");
                co_return *result;
            }
            auto close_output() -> capy::task<bool> {
                co_return relay_ ? co_await relay_->close_output() : false;
            }
            auto upload() -> capy::task<bool> {
                co_return relay_ ? co_await relay_->upload({}, session_.traffic_delivery()) : false;
            }
            auto download() -> capy::task<bool> {
                co_return relay_ ? co_await relay_->download({}, session_.traffic_delivery()) : false;
            }
        };
    }

    auto make_vless_enc_layer_factory(vless::detail::ClientProfile&& profile, std::uint32_t timeout_ms) -> TunnelLayerFactory {
        auto shared = std::make_unique<OwnedEncProfile>(std::move(profile), std::nullopt, timeout_ms);
        return TunnelLayerFactory{[profile = std::move(shared)](Session& session, pro::proxy<TunnelFacade>&& lower) {
            if (!lower) return pro::proxy<TunnelFacade>{};
            return pro::make_proxy<TunnelFacade, VlessEncTunnel>(session, std::move(lower), profile->value);
        }};
    }

    auto make_vless_enc_factory(vless::detail::ClientProfile&& profile, std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms,
                                TcpSocketOptions const& tcp_options, bool fast_open, bool packetaddr, bool fixed_udp,
                                quic_ech::Profile&& ech_profile) -> TunnelFactory {
        auto shared = std::make_unique<OwnedEncProfile>(std::move(profile), bootstrap, timeout_ms, tcp_options, std::move(ech_profile));
        auto* layer_profile = shared.get();
        auto factory = TunnelFactory{[profile = std::move(shared), fast_open](Session& session, io::io_context& context, bool relay_local, TcpSocketOptions const* inherited) -> pro::proxy<TunnelFacade> {
            if (profile->timeout_ms > 10000)
                session.handshake_deadline = std::max(session.handshake_deadline, session.started + std::chrono::milliseconds(profile->timeout_ms) + std::chrono::seconds(1));
            bool tfo = inherited ? inherited->tcp_fast_open.value_or(false) : fast_open;
            auto boot = profile->bootstrap();
            return pro::make_proxy<TunnelFacade, VlessEncTunnel>(session, context, profile->value, boot,
                relay_local, inherited ? *inherited : profile->effective_tcp_options(), tfo,
                boot ? std::nullopt : parse_static_endpoint(profile->value.host, profile->value.port), profile->ech.get());
        }, timeout_ms, [layer_profile](Session& session, io::io_context& context, TunnelFactory const& detour, bool relay_local) {
            return pro::make_proxy<TunnelFacade, VlessEncTunnel>(session, context, detour, layer_profile->value,
                layer_profile->bootstrap(), relay_local, layer_profile->ech.get());
        }, std::nullopt, tcp_options.configured() || fast_open};
        factory.packet_dual_family = packetaddr; factory.packet_fixed_peer = fixed_udp;
        factory.pinned_egress = PinnedEgress::from(tcp_options.binding); return factory;
    }
}
