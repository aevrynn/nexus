// Private framed datagram reader shared by ordinary and FakeIP UDP streams.
module;

module relay;
import :session_udp_types;
import std;
import capy;
import corosio;
import net.datagram_frame;
import proxy.v5;
import net.udp_association;
import net.associated_udp_ingress;
import net.associated_udp_route;
import net.udp_authorization;

namespace relay::session_udp_detail {
    auto uot_read_framed(Session& session, net::associated_udp::UdpIngress& ingress,
        pro::proxy<TunnelFacade>& tunnel, net::UdpAuthorization& authorization, net::DatagramFraming framing,
        std::size_t outbound, net::ProxyAddress peer, net::associated_udp::UdpPeer const* alias, bool const* closing, Clock::time_point* touched)
        -> capy::task<> {
        auto active = [&] { return !session.closed && !ingress.closed() && (!closing || !*closing); };
        net::DatagramDecoder decoder(framing, peer);
        std::array<std::uint8_t, 16384> bytes;
        while (active()) {
            auto result = co_await tunnel->read(bytes);
            if (!result || !*result) co_return;
            std::size_t offset = 0;
            while (offset < *result && active()) {
                auto packet = decoder.next(std::span(bytes).subspan(offset, *result - offset));
                offset += packet.consumed;
                if (packet.status == net::DatagramStatus::incomplete) break;
                if (packet.status != net::DatagramStatus::accepted) co_return;
                if (packet.destination.family == net::ProxyAddressFamily::domain) co_return;
                net::UdpEndpoint source{packet.destination.family == net::ProxyAddressFamily::ipv4 ? std::uint8_t{4} : std::uint8_t{6},
                    {}, packet.destination.port};
                std::copy_n(packet.destination.bytes.begin(), packet.destination.length, source.address.begin());
                while (active() && authorization.classify(source) == net::UdpReplyAuthorization::pending) {
                    ingress.changed().clear();
                    if (!active() || authorization.classify(source) != net::UdpReplyAuthorization::pending) break;
                    // complete_tunnel publishes the sender's decision. Rotation,
                    // alias eviction and shutdown wake this wait as well.
                    auto [error] = co_await ingress.changed().wait();
                    if (error) co_return;
                }
                if (active() && authorization.accepts(source)) {
                    auto const reply_peer = alias ? *alias : source;
                    while (active()) {
                        auto queued = ingress.queue_tunnel_reply(reply_peer, packet.payload, outbound);
                        if (!queued) co_return;
                        if (*queued != net::associated_udp::UdpReplyStatus::busy) {
                            if (touched && *queued == net::associated_udp::UdpReplyStatus::queued) *touched = Clock::now();
                            break;
                        }
                        auto [error] = co_await ingress.wait_reply_space();
                        if (error) co_return;
                    }
                }
            }
        }
    }
}
