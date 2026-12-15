module relay;
import proxy.v4;
import std;
import capy;
import corosio;
import coro.quitter;
import vless;
import reality.client;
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
        using vless_out_detail::endpoint_request;
        using vless_out_detail::fixed_request;
        using vless_out_detail::packet_format;
        using OwnedEncProfile = vless_out_detail::OwnedVlessProfile;
        using EncDetourStream = vless_out_detail::DetourStreamAdapter;

        struct EncLower {
            net::SocketByteStream<Socket>* raw = nullptr;
            websocket::VlessByteStream<Socket>* tls = nullptr;
            std::vector<std::uint8_t> unread;
            std::size_t unread_off = 0;
            auto cancel() noexcept -> void {
                if (tls) tls->cancel();
                else if (raw) raw->cancel();
            }
            auto read(std::span<std::uint8_t> out, tls::detail::ApplicationDeadline dl = {})
                -> capy::task<std::expected<std::size_t, tls::detail::ByteStreamError>> {
                if (unread_off < unread.size()) {
                    auto const take = std::min(out.size(), unread.size() - unread_off);
                    std::copy_n(unread.data() + unread_off, take, out.data());
                    unread_off += take;
                    if (unread_off == unread.size()) { unread.clear(); unread_off = 0; }
                    co_return take;
                }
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

            template<class T, class N, class R>
            friend auto vless_out_detail::dial_vless_transport(T&, bool, Clock::time_point, N&&, R&&)
                -> capy::task<TunnelConnectResult>;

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

            auto reset_attempt() noexcept -> void {
                relay_.reset(); client_.reset(); enc_stream_.reset(); enc_lower_ = {};
                tls_stream_.reset(); raw_stream_.reset(); owner_.reset(); socket_.reset(); tcp_mask_.reset(); inner_socket_.reset(); tcp_.reset(); fast_.reset();
            }

            auto negotiate_layers(Clock::time_point deadline, quic::EchConfig const* ech_ptr) -> capy::task<TunnelConnectResult> {
                if (profile_.has_tls) {
                    std::shared_ptr<reality::ClientVerifyStatus> reality_status;
                    auto hs = vless_out_detail::make_vless_handshake(profile_, mode_, deadline, ech_ptr, &reality_status);
                    if (!hs) co_return hs.error();
                    owner_ = std::make_unique<tls::detail::ClientConnection<Socket>>(socket_, std::move(*hs));
                    auto connected = co_await owner_->start();
                    if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                    if (!connected) co_return connected.error() == tls::detail::AsyncHandshakeError::timeout ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
                    if (reality_status && !reality_status->reality_verified.load(std::memory_order_acquire)) {
                        auto const negotiated = owner_->negotiated();
                        co_await vless_out_detail::send_reality_cover_fallback(
                            owner_->application(), profile_.server_name,
                            negotiated ? negotiated->alpn : std::optional<std::vector<std::uint8_t>>{}, deadline);
                        co_return TunnelConnectResult::failed;
                    }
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
                    enc_lower_ = {&*raw_stream_, nullptr, {}, 0};
                    if (profile_.transport) {
                        if (profile_.transport->websocket()) co_return TunnelConnectResult::failed;
                        auto up = co_await httpupgrade::connect(enc_lower_, *profile_.transport, deadline);
                        if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                        if (!up) co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
                        enc_lower_.unread = std::move(up->unread);
                        enc_lower_.unread_off = 0;
                    }
                }
                auto enc_ctx = profile_.encryption_context();
                auto enc_res = co_await vless::encryption::client_handshake(enc_ctx, enc_lower_, deadline, &context_);
                if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
                if (!enc_res) co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
                enc_stream_.emplace(std::move(*enc_res));
                co_return TunnelConnectResult::connected;
            }

            auto connect_transport(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                co_return co_await vless_out_detail::dial_vless_transport(*this, profile_.has_tls, deadline,
                    [this](Clock::time_point dl, quic::EchConfig const* ech) { return negotiate_layers(dl, ech); },
                    [this]() noexcept { enc_stream_.reset(); enc_lower_ = {}; tls_stream_.reset(); raw_stream_.reset(); owner_.reset(); });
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
                auto request = (!mux && !fixed) ? endpoint_request(profile_, destination)
                                                : vless::TcpRequest{.user = profile_.user};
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
