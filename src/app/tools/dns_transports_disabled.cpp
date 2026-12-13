module cli.dns_transports;
import std;
import config;
import dns.corosio_query;
import relay;

namespace cli {
    auto prepare_encrypted_dns_transport(config::DnsTls const& profile,config::TcpSocketOptions const&,
        std::optional<std::chrono::milliseconds>,std::optional<std::size_t>,dns::detail::TransportSnapshotRef,
        std::optional<std::string>* trust_identity_out,PinnedTrustAnchors const*,PinnedTrustAnchors* trust_anchors_out)
        -> std::expected<dns::detail::ProtectedQuery,std::string> {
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
        -> std::expected<dns::detail::ProtectedQuery,std::string> {
        if (hosts_hash_out) hosts_hash_out->reset();
        switch (server.kind) {
        case config::DnsServerKind::dhcp: return prepare_dhcp_dns_transport(server);
        case config::DnsServerKind::mdns: return prepare_mdns_transport(server);
        case config::DnsServerKind::local_bridge: return prepare_local_bridge_dns_transport(server);
        case config::DnsServerKind::hosts:
            return std::unexpected("DNS hosts transport requires dns-tls build feature");
        case config::DnsServerKind::tailscale:
        case config::DnsServerKind::openvpn:
        case config::DnsServerKind::openconnect:
            return prepare_endpoint_dns_transport(server, std::move(binding));
        case config::DnsServerKind::standard:
            return std::unexpected("invalid extra DNS server kind");
        }
        std::unreachable();
    }

    auto prepare_proxy_plain_dns(bool,std::size_t,dns::detail::TransportSnapshotRef,
        std::weak_ptr<relay::SharedOutbounds const>,bool)
        -> std::expected<dns::detail::ProtectedQuery,std::string> {
        return std::unexpected("detoured DNS transport requires dns-tls");
    }
}
