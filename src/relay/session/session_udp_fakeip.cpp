// FakeIP UDP alias resolution and routing adapter for SOCKS5 UDP sessions.
module relay;
import :session_udp_alias_tunnel;
import std;
import capy;
import corosio;
import net.datagram_frame;
import relay.request_backend;
import net.udp_association;
import net.associated_udp_ingress;

namespace relay::session_udp_detail {
#ifdef NEXUS_ENABLE_FAKEIP
    auto udp_fakeip_target(Session& session, net::associated_udp::UdpDatagram const& packet)
        -> std::expected<dns::SharedFakeIpRequest, dns::FakeIpRegistryError> {
        auto const family = packet.family == 4 ? net::ProxyAddressFamily::ipv4
            : packet.family == 6 ? net::ProxyAddressFamily::ipv6 : net::ProxyAddressFamily::domain;
        net::ProxyAddress const request{family, packet.address, packet.address_length, packet.port};
        return dns::translate_fakeip_request(*session.fakeip, request, session.fakeip_view);
    }

    auto udp_fakeip_domain(net::associated_udp::UdpDatagram packet, net::ProxyAddress const& request) -> net::associated_udp::UdpDatagram {
        packet.family = 0;
        packet.address_length = request.length;
        packet.address = request.bytes;
        return packet;
    }

    auto udp_send_alias(Session& session, io::io_context& context, net::associated_udp::UdpIngress& ingress, UdpResolution& resolution,
        net::associated_udp::UdpDatagram const& domain, std::span<io::endpoint const> endpoints,
        std::shared_ptr<UdpFakeIpLease> const& lease,
        std::optional<std::size_t> rule, std::size_t outbound, std::uint16_t dial_port) -> capy::task<void> {
        for (auto const& endpoint : endpoints) {
            if (endpoint.address().is_v6() && endpoint.address().to_v6().scope_id()) continue;
            net::associated_udp::UdpPeer candidate{endpoint.address().is_v4() ? std::uint8_t{4} : std::uint8_t{6}, {}, endpoint.port()};
            if (candidate.family == 4) {
                auto address = endpoint.address().to_v4().to_bytes();
                std::ranges::copy(address, candidate.address.begin());
            } else {
                auto address = endpoint.address().to_v6().to_bytes();
                std::ranges::copy(address, candidate.address.begin());
            }
            while (!session.closed && !resolution.canceled && Clock::now() < resolution.deadline) {
                auto sent = co_await ingress.send_alias(context, session.closed, domain, candidate, lease, rule, {}, outbound, dial_port);
                if (sent) { session.touched = Clock::now(); co_return; }
                auto error = std::get_if<std::error_code>(&sent.error());
                if (!error || (*error != std::errc::resource_unavailable_try_again && *error != std::errc::interrupted)) break;
                auto [delayed] = co_await io::delay(std::chrono::milliseconds(5));
                if (delayed) session.close();
            }
        }
    }
#endif
}
