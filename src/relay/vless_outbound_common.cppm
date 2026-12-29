// Shared VLESS / VLESS-Encryption outbound request helpers, owned profile, detour adapter, and transport dialer.
module relay:vless_outbound_common;
import std;
import capy;
import corosio;
import proxy.v4;
import vless;
import vless.client_profile;
import reality.client;
import tls.client_handshake_io;
import tls.connector;
import net.connect_stage;
import net.datagram_frame;
import net.finalmask_tcp;
import net.tcp_connect;
import net.tcp_fast_open_stream;
import net.unified_stream;
import platform.socket_options;
import platform.wall_clock;
import quic.ech_config;
import :types;
import :tunnel_facade;
import :session_interface;
import :internal_decls;
import :quic_ech;

namespace relay::vless_out_detail {
    using Profile = vless::detail::ClientProfile;
    using Mode = tls::detail::TransportMode;
    using Socket = net::UnifiedStreamSocket;

    inline auto domain_request(Profile const& profile, std::string_view domain, std::uint16_t port) -> vless::TcpRequest {
        return {.user = profile.user, .kind = vless::AddressKind::domain, .port = port,
            .address = {domain.begin(), domain.end()}};
    }

    inline auto endpoint_request(Profile const& profile, io::endpoint destination) -> vless::TcpRequest {
        vless::TcpRequest request;
        request.user = profile.user;
        request.port = destination.port();
        auto address = destination.address();
        if (address.is_v4()) {
            request.kind = vless::AddressKind::ipv4;
            auto bytes = address.to_v4().to_bytes();
            request.address.assign(bytes.begin(), bytes.end());
        } else {
            request.kind = vless::AddressKind::ipv6;
            auto bytes = address.to_v6().to_bytes();
            request.address.assign(bytes.begin(), bytes.end());
        }
        return request;
    }

    inline auto fixed_request(Profile const& profile, net::ProxyAddress const& peer) -> std::optional<vless::TcpRequest> {
        if (!profile.fixed_udp || !net::valid_proxy_address(peer) || !peer.port ||
            peer.family == net::ProxyAddressFamily::domain) return {};
        auto kind = peer.family == net::ProxyAddressFamily::ipv4 ? vless::AddressKind::ipv4 : vless::AddressKind::ipv6;
        return vless::TcpRequest{.user = profile.user, .kind = kind, .port = peer.port,
            .address = {peer.bytes.begin(), peer.bytes.begin() + peer.length}, .command = vless::TargetCommand::udp};
    }

    inline auto packet_format(Profile const& profile) noexcept -> net::PacketTransport {
        if (profile.fixed_udp) return {net::PacketTransportKind::framed, {.connected = true}};
        if (profile.packetaddr) return {net::PacketTransportKind::framed, {net::AddressWire::packetaddr}};
        return {net::PacketTransportKind::xudp};
    }

    struct OwnedVlessProfile {
        static constexpr std::uint32_t kNoBootstrap = ~std::uint32_t{0};
        Profile value;
        std::unique_ptr<quic_ech::Profile> ech;
        std::unique_ptr<TcpSocketOptions> tcp_options;
        std::uint32_t bootstrap_idx = kNoBootstrap;
        std::uint32_t timeout_ms = 0;

        [[nodiscard]] auto bootstrap() const noexcept -> std::optional<std::size_t> {
            return bootstrap_idx == kNoBootstrap ? std::nullopt : std::optional<std::size_t>{bootstrap_idx};
        }
        [[nodiscard]] auto effective_tcp_options() const noexcept -> TcpSocketOptions const& {
            static TcpSocketOptions const kDefault{};
            return tcp_options ? *tcp_options : kDefault;
        }
        OwnedVlessProfile(Profile&& profile, std::optional<std::size_t> bootstrap_, std::uint32_t timeout,
                          TcpSocketOptions options = {}, quic_ech::Profile ech_ = {})
            : value(std::move(profile)),
              ech((!ech_.dns_name.empty() || ech_.config.has_value()) ? std::make_unique<quic_ech::Profile>(std::move(ech_)) : nullptr),
              tcp_options(options.configured() ? std::make_unique<TcpSocketOptions>(std::move(options)) : nullptr),
              bootstrap_idx(bootstrap_ ? static_cast<std::uint32_t>(*bootstrap_) : kNoBootstrap),
              timeout_ms(timeout) {}
    };

    struct DetourStreamAdapter {
        pro::proxy<TunnelFacade>& lower;
        auto read(std::span<std::uint8_t> bytes) { return lower->read(bytes); }
        auto send(std::span<std::uint8_t const> bytes) { return lower->send(bytes); }
        auto close_output() { return lower->close_output(); }
        auto cancel() noexcept -> void { if (lower) lower->cancel(); }
    };

    inline auto make_vless_handshake(Profile const& profile, Mode mode, Clock::time_point deadline,
                                     quic::EchConfig const* ech = nullptr,
                                     std::shared_ptr<reality::ClientVerifyStatus>* reality_status = nullptr)
        -> std::expected<tls::ClientHandshakeIo, TunnelConnectResult> {
        auto deadline_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline.time_since_epoch()).count();
        auto now = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
        auto seconds = platform::calibrated_wall_seconds();
        if (now < 0 || seconds < 0) return std::unexpected(TunnelConnectResult::failed);
        if (deadline_ms <= now) return std::unexpected(TunnelConnectResult::timeout);
        auto hs = profile.handshake(static_cast<std::uint64_t>(now), static_cast<std::uint64_t>(deadline_ms), seconds, {}, ech, reality_status);
        if (!hs) return std::unexpected(mode == Mode::layered ? TunnelConnectResult::failed : TunnelConnectResult::retryable);
        return std::move(*hs);
    }

    template<class AppStream>
    auto send_reality_cover_fallback(AppStream* app, std::string_view server_name,
                                     std::optional<std::vector<std::uint8_t>> const& negotiated_alpn,
                                     Clock::time_point deadline) -> capy::task<void> {
        if (!app) co_return;
        auto const cover_dl = std::min(deadline, Clock::now() + std::chrono::seconds(2));
        bool const is_h2 = negotiated_alpn && std::ranges::equal(*negotiated_alpn, std::string_view("h2"));
        if (!is_h2 && !server_name.empty()) {
            auto req = std::format("GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", server_name);
            auto bytes = std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(req.data()), req.size());
            (void)co_await app->send(bytes, cover_dl);
        }
        (void)co_await app->close_notify(cover_dl);
    }

    template<class Underlying>
    auto bind_finalmask_transport(Profile const& profile, Underlying& underlying,
                                  Socket& inner_socket, std::unique_ptr<net::finalmask::TcpMaskStream<Socket>>& tcp_mask,
                                  Socket& socket) -> void {
        if (auto fm = profile.finalmask_tcp(); !fm.empty()) {
            inner_socket.bind(underlying);
            tcp_mask = std::make_unique<net::finalmask::TcpMaskStream<Socket>>(inner_socket, fm);
            socket.bind(*tcp_mask);
        } else {
            socket.bind(underlying);
        }
    }

    template<class Tunnel, class NegotiateFn, class ResetLayeredFn>
    auto dial_vless_transport(Tunnel& self, bool resolve_ech, Clock::time_point deadline,
                              NegotiateFn&& negotiate, ResetLayeredFn&& reset_layered)
        -> capy::task<TunnelConnectResult> {
        std::optional<quic::EchConfig> ech;
        if (resolve_ech && self.ech_) {
            self.session_.connect_stage = net::ConnectStage::bootstrap;
            auto resolved_ech = co_await self.ech_->resolve(
                self.session_, self.context_, self.ech_dns_, self.bootstrap_,
                self.profile_.port, deadline, quic_ech::Transport::tcp);
            if (self.stop_.stop_requested() || self.session_.closed) co_return TunnelConnectResult::failed;
            if (!resolved_ech) co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            ech = std::move(*resolved_ech);
        }
        auto const* ech_ptr = ech ? &*ech : nullptr;
        if (self.mode_ == Mode::layered) {
            if (!self.lower_.tunnel && !self.lower_.factory) co_return TunnelConnectResult::failed;
            LowerConnector::Candidates candidates;
            for (;;) {
                if (self.lower_.factory) {
                    self.session_.connect_stage = net::ConnectStage::other;
                    auto connected = co_await self.lower_.connect(self.session_, deadline, candidates);
                    if (connected != TunnelConnectResult::connected) co_return connected;
                }
                self.socket_.reset(); self.tcp_mask_.reset(); self.inner_socket_.reset();
                bind_finalmask_transport(self.profile_, self.lower_stream_, self.inner_socket_, self.tcp_mask_, self.socket_);
                auto res = co_await negotiate(deadline, ech_ptr);
                if (res == TunnelConnectResult::connected) co_return res;
                auto timed_out = res == TunnelConnectResult::timeout || Clock::now() >= deadline;
                self.socket_.reset(); self.tcp_mask_.reset(); self.inner_socket_.reset();
                reset_layered();
                if (timed_out) co_return TunnelConnectResult::timeout;
                if (!self.lower_.retry()) co_return TunnelConnectResult::failed;
            }
        }
        std::optional<std::vector<io::endpoint>> resolved;
        std::span<io::endpoint const> candidates;
        std::array<io::endpoint, 1> static_arr{};
        if (self.static_endpoint_ && !self.bootstrap_) {
            if (self.mode_ == Mode::fast_open) {
                resolved.emplace(1, *self.static_endpoint_);
                candidates = *resolved;
            } else {
                static_arr[0] = *self.static_endpoint_;
                candidates = static_arr;
            }
        } else {
            self.session_.connect_stage = net::ConnectStage::bootstrap;
            resolved = self.bootstrap_
                ? co_await resolve_bootstrap_owned(self.session_, self.context_, self.local_dns_, *self.bootstrap_, self.profile_.host, self.profile_.port, deadline)
                : co_await resolve_local_owned(self.session_, self.context_, self.local_dns_, self.profile_.host, self.profile_.port, deadline);
            if (self.stop_.stop_requested() || self.session_.closed) co_return TunnelConnectResult::failed;
            if (!resolved || resolved->empty())
                co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
            candidates = *resolved;
        }
        if (self.mode_ == Mode::fast_open) {
            self.session_.connect_stage = net::ConnectStage::fast_open;
            self.fast_ = std::make_unique<net::FastOpenStream>(self.context_, std::move(*resolved), deadline, self.tcp_options_);
            bind_finalmask_transport(self.profile_, *self.fast_, self.inner_socket_, self.tcp_mask_, self.socket_);
            auto res = co_await negotiate(deadline, ech_ptr);
            co_return res == TunnelConnectResult::connected ? res
                : (res == TunnelConnectResult::timeout || Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed);
        }
        for (auto const& endpoint : candidates) {
            if (self.stop_.stop_requested() || self.session_.closed) co_return TunnelConnectResult::failed;
            if (!valid_destination(endpoint)) continue;
            self.session_.connect_stage = net::ConnectStage::tcp_prepare;
            self.tcp_.emplace(self.context_);
            bool prep_failed = false;
            std::error_code error;
            if (self.tcp_options_.binding.network) {
                self.session_.connect_stage = net::ConnectStage::tcp_network;
                auto cand = net::connect_tcp_endpoint(*self.tcp_, endpoint, self.tcp_options_, prep_failed, deadline);
                auto [res, sel] = co_await corosio::timeout(std::move(cand), deadline);
                (void)sel;
                error = res;
            } else {
                if (self.tcp_options_.configured()) {
                    auto prep = (self.tcp_options_.binding.protect_path.empty() ? net::prepare_tcp_socket(*self.tcp_, endpoint, self.tcp_options_, deadline) :
                        co_await net::prepare_protected_tcp(*self.tcp_, endpoint, self.tcp_options_, deadline));
                    bool const expired = Clock::now() >= deadline || (prep && prep == std::errc::timed_out);
                    if (prep || expired) {
                        self.tcp_.reset();
                        co_return expired ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                    }
                }
                self.session_.connect_stage = net::ConnectStage::tcp;
                auto [res] = co_await corosio::timeout(self.tcp_->connect(endpoint), deadline);
                error = res;
            }
            if (self.stop_.stop_requested() || self.session_.closed) { self.reset_attempt(); co_return TunnelConnectResult::failed; }
            if (error || Clock::now() >= deadline) {
                bool timed_out = capy::is_timeout(error) || Clock::now() >= deadline;
                self.reset_attempt();
                if (prep_failed) co_return TunnelConnectResult::failed;
                if (timed_out) co_return TunnelConnectResult::timeout;
                continue;
            }
            platform::tune_tcp_low_latency(self.tcp_->native_handle());
            bind_finalmask_transport(self.profile_, *self.tcp_, self.inner_socket_, self.tcp_mask_, self.socket_);
            auto res = co_await negotiate(deadline, ech_ptr);
            if (res == TunnelConnectResult::connected) co_return res;
            self.reset_attempt();
            if (res == TunnelConnectResult::timeout || Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            if (res == TunnelConnectResult::failed) co_return TunnelConnectResult::failed;
        }
        co_return TunnelConnectResult::retryable;
    }
}
