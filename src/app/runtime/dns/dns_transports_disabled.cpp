module cli.dns_transports;
import std;
import platform.wall_clock;
import logging.cli;
import corosio;
import config;
import dns.corosio_query;
import dns.input_budget;
import dns.message;
import platform.ip_address;
import platform.socket_options;
import relay;

namespace cli {
#ifndef MCPP_FEATURE_DNS_TLS
    auto prepare_encrypted_dns_transport(config::DnsTls const& profile, config::TcpSocketOptions const&,
        std::optional<std::chrono::milliseconds>, std::optional<std::size_t>, dns::detail::TransportSnapshotRef,
        std::optional<std::string>* trust_identity_out, PinnedTrustAnchors const*, PinnedTrustAnchors* trust_anchors_out,
        std::shared_ptr<platform::WallClock> const&)
        -> std::expected<dns::detail::ProtectedQuery, std::string> {
        if (trust_identity_out) trust_identity_out->reset();
        if (trust_anchors_out) trust_anchors_out->reset();
        switch (profile.transport) {
        case config::DnsSecurity::tls:
            return std::unexpected("DNS over TLS is unavailable in this build");
        case config::DnsSecurity::https:
            return std::unexpected("DNS over HTTPS is unavailable in this build");
        case config::DnsSecurity::https3:
            return std::unexpected("DNS over HTTP/3 is unavailable in this build");
        case config::DnsSecurity::quic:
            return std::unexpected("DNS over QUIC is unavailable in this build");
        }
        std::unreachable();
    }

    auto prepare_extra_dns_transport(config::DnsServer const& server, EndpointDnsBinding binding,
        std::optional<std::string>* hosts_hash_out)
        -> std::expected<dns::detail::ProtectedQuery, std::string> {
        if (hosts_hash_out) hosts_hash_out->reset();
        switch (server.kind) {
        case config::DnsServerKind::dhcp: return prepare_dhcp_dns_transport(server);
        case config::DnsServerKind::mdns: return prepare_mdns_transport(server);
        case config::DnsServerKind::local_bridge: return prepare_local_bridge_dns_transport(server);
        case config::DnsServerKind::hosts:
            return std::unexpected("DNS hosts transport requires dns-tls build feature");
        case config::DnsServerKind::mesh:
        case config::DnsServerKind::plugin:
            return prepare_endpoint_dns_transport(server, std::move(binding));
        case config::DnsServerKind::standard:
            return std::unexpected("invalid extra DNS server kind");
        }
        std::unreachable();
    }

    auto prepare_proxy_plain_dns(bool, std::size_t, dns::detail::TransportSnapshotRef,
        std::weak_ptr<relay::SharedOutbounds const>, bool)
        -> std::expected<dns::detail::ProtectedQuery, std::string> {
        return std::unexpected("detoured DNS transport requires dns-tls");
    }

    auto configure_dns_detours(corosio::io_context&, std::chrono::milliseconds, logging::Runtime const*, bool) -> void {}
    auto reap_idle_dns_detours(corosio::io_context&, std::chrono::steady_clock::time_point) noexcept -> void {}
    auto retire_dns_detours(corosio::io_context&, bool, std::span<std::size_t const>) noexcept -> void {}
#endif

#ifndef MCPP_FEATURE_DNS_HTTPS
    auto prepare_proxy_https(std::string_view, std::string_view, std::string_view, std::size_t,
        dns::detail::TransportSnapshotRef, std::shared_ptr<platform::WallClock> const&)
        -> std::expected<dns::detail::ProtectedQuery, std::string> {
        return std::unexpected("DNS over HTTPS is unavailable in this build");
    }
#endif

#ifndef MCPP_FEATURE_DNS_QUIC
    auto prepare_proxy_quic(std::string_view, std::string_view, std::size_t, bool,
        dns::detail::TransportSnapshotRef, std::shared_ptr<platform::WallClock> const&)
        -> std::expected<dns::detail::ProtectedQuery, std::string> {
        return std::unexpected("DNS over QUIC is unavailable in this build");
    }
#endif

#ifndef MCPP_FEATURE_DNS_HTTPS3
    auto prepare_dns_https3(std::string_view, std::string_view, std::string_view, platform::SocketBinding,
        std::optional<std::chrono::milliseconds>, std::optional<std::size_t>, dns::detail::TransportSnapshotRef,
        std::shared_ptr<platform::WallClock> const&)
        -> std::expected<dns::detail::ProtectedQuery, std::string> {
        return std::unexpected("DNS over HTTP/3 is unavailable in this build");
    }
#endif

#ifndef MCPP_FEATURE_DNS_DHCP
    auto resolve_dhcp_endpoint(platform::IpAddress const&, std::string_view,
        std::string_view, std::uint16_t) noexcept -> std::optional<corosio::endpoint> {
        return std::nullopt;
    }

    auto query_dhcp_endpoints(corosio::io_context&, std::span<corosio::endpoint const>,
        dns::QueryMessage const&, std::uint16_t, std::chrono::steady_clock::time_point,
        dns::InputBudget&, std::stop_token)
        -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
        co_return std::unexpected(dns::detail::UdpError::transport);
    }

    auto prepare_dhcp_dns_transport(config::DnsServer const&)
        -> std::expected<dns::detail::ProtectedQuery, std::string> {
        return std::unexpected("DHCP DNS server requires the dns-dhcp build feature");
    }
#endif

#ifndef MCPP_FEATURE_DNS_MDNS
    auto convert_mdns_response(dns::Question const&, std::uint16_t, std::span<std::uint8_t const>)
        -> std::expected<std::optional<dns::Response>, dns::detail::UdpError> {
        return std::unexpected(dns::detail::UdpError::transport);
    }

    auto prepare_mdns_transport(config::DnsServer const&)
        -> std::expected<dns::detail::ProtectedQuery, std::string> {
        return std::unexpected("mDNS server requires the dns-mdns build feature");
    }
#endif
}
