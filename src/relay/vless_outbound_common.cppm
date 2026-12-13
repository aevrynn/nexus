// Shared VLESS / VLESS-Encryption outbound request helpers, owned profile, and detour stream adapter.
module relay:vless_outbound_common;
import std;
import proxy.v4;
import vless;
import vless.client_profile;
import net.datagram_frame;
import :types;
import :tunnel_facade;
import :quic_ech;

namespace relay::vless_out_detail {
    using Profile = vless::detail::ClientProfile;

    inline auto domain_request(Profile const& profile, std::string_view domain, std::uint16_t port) -> vless::TcpRequest {
        return {.user = profile.user, .kind = vless::AddressKind::domain, .port = port,
            .address = {domain.begin(), domain.end()}};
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
}
