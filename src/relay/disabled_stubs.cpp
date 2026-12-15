module relay;
import std;
import config;
import corosio;
import xhttp.config;

namespace relay {
#if defined(MCPP_FEATURE_ANYTLS_OUTBOUND) && !defined(MCPP_FEATURE_ANYTLS)
    auto make_anytls_inbound_factory(std::string_view, std::string_view,
        std::span<std::string const>, std::span<std::string const>,
        std::optional<HttpUpgradeTransport>, std::optional<GrpcTransport>,
        InboundTlsRuntime const&) -> std::expected<InboundFactory, std::string> {
        return std::unexpected("AnyTLS inbound is unavailable in this build");
    }
#endif

#if defined(MCPP_FEATURE_TROJAN_OUTBOUND) && !defined(MCPP_FEATURE_TROJAN)
    auto make_trojan_inbound_factory(std::string_view, std::string_view,
        std::span<std::string const>, std::span<std::string const>,
        std::optional<HttpUpgradeTransport>, std::optional<GrpcTransport>,
        std::optional<config::InboundMultiplexConfig>, std::optional<config::FallbackTarget>,
        std::span<std::pair<std::string, config::FallbackTarget> const>, InboundTlsRuntime const&)
        -> std::expected<InboundFactory, std::string> {
        return std::unexpected("Trojan inbound is unavailable in this build");
    }
#endif

#if defined(MCPP_FEATURE_SS2022_OUTBOUND) && !defined(MCPP_FEATURE_SS2022)
    auto make_shadowsocks_inbound_factory(std::span<std::uint8_t const>,
        std::span<ShadowsocksUserKey const>, ShadowsocksCipher,
        std::optional<config::InboundMultiplexConfig>) -> std::expected<InboundFactory, std::string> {
        return std::unexpected("Shadowsocks 2022 inbound is unavailable in this build");
    }
#endif

#if defined(MCPP_FEATURE_VLESS_OUTBOUND) && !defined(MCPP_FEATURE_VLESS)
    auto make_vless_inbound_factory(std::string_view, std::string_view,
        std::span<std::string const>, bool, std::optional<RealityInbound>,
        std::span<std::string const>, std::optional<HttpUpgradeTransport>,
        std::optional<GrpcTransport>, std::optional<config::InboundMultiplexConfig>,
        InboundTlsRuntime const&, std::string_view, std::optional<net::finalmask::Config>,
        std::span<std::uint8_t const>)
        -> std::expected<InboundFactory, std::string> {
        return std::unexpected("VLESS inbound is unavailable in this build");
    }
#endif

#if defined(MCPP_FEATURE_XHTTP_VLESS_OUTBOUND) && !defined(MCPP_FEATURE_XHTTP_VLESS)
    class Xhttp3Inbound {};

    auto make_vless_xhttp_inbound_factory(std::string_view, std::string_view,
        std::span<std::string const>, std::span<std::string const>, xhttp::Profile,
        std::optional<RealityInbound>, InboundTlsRuntime const&) -> std::expected<InboundFactory, std::string> {
        return std::unexpected("VLESS XHTTP inbound is unavailable in this build");
    }

    auto Server::prepare_xhttp3(std::string_view, std::string_view, std::span<std::string const>,
        std::span<std::string const>, xhttp::Profile) -> std::expected<void, std::string> {
        return std::unexpected("VLESS XHTTP HTTP/3 inbound is unavailable in this build");
    }

    auto Server::start_xhttp3(corosio::endpoint) -> std::expected<std::uint16_t, std::error_code> {
        return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
    }

    auto Server::drain_xhttp3() noexcept -> void {}
    auto Server::stop_xhttp3() noexcept -> void {}
    auto Server::xhttp3_drained() const noexcept -> bool { return true; }
#endif

#if defined(MCPP_FEATURE_NAIVE_OUTBOUND) && !defined(MCPP_FEATURE_NAIVE)
    struct ModernHttp3Inbound {};

    auto make_naive_h2_inbound_factory(config::NaiveInbound const&, InboundTlsRuntime const&)
        -> std::expected<InboundFactory, std::string> {
        return std::unexpected("NaiveProxy inbound is unavailable in this build");
    }

    auto make_http_modern_inbound_factory(config::HttpInbound const&, std::optional<Credentials> const&,
        InboundTlsRuntime const&) -> std::expected<InboundFactory, std::string> {
        return std::unexpected("HTTP TLS inbound is unavailable in this build");
    }

    auto Server::prepare_modern_h3_naive(config::NaiveInbound const&) -> std::expected<void, std::string> {
        return std::unexpected("NaiveProxy HTTP/3 inbound is unavailable in this build");
    }

    auto Server::prepare_modern_h3_http(config::HttpInbound const&, std::optional<Credentials> const&)
        -> std::expected<void, std::string> {
        return std::unexpected("HTTP/3 inbound is unavailable in this build");
    }

    auto Server::start_modern_h3(corosio::endpoint) -> std::expected<std::uint16_t, std::error_code> {
        return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
    }

    auto Server::drain_modern_h3() noexcept -> void {}
    auto Server::stop_modern_h3() noexcept -> void {}
    auto Server::modern_h3_drained() const noexcept -> bool { return true; }
#endif

    namespace endpoints {
#ifndef MCPP_FEATURE_WIREGUARD
        auto make_wireguard_raw_l3(config::WireGuardEndpoint const&, RawL3Callbacks)
            -> std::expected<RawL3Session, std::string> {
            return std::unexpected("WireGuard system TUN is unavailable in this build");
        }
#endif

#ifndef MCPP_FEATURE_OPENVPN
        auto make_openvpn_raw_l3(config::OpenVpnClientEndpoint const&, std::uint64_t, RawL3Callbacks)
            -> std::expected<RawL3Session, std::string> {
            return std::unexpected("OpenVPN system TUN is unavailable in this build");
        }
#endif

#ifndef MCPP_FEATURE_OPENCONNECT
        auto make_openconnect_raw_l3(config::OpenConnectEndpoint const&, std::uint64_t, RawL3Callbacks)
            -> std::expected<RawL3Session, std::string> {
            return std::unexpected("OpenConnect system TUN is unavailable in this build");
        }
#endif
    }
}
