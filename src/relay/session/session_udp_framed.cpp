// Private framed datagram reader shared by ordinary and FakeIP UDP streams.
module;

module relay;
import :session_udp_types;
import std;
import capy;
import corosio;
import net.datagram_frame;
import proxy.v5;
import socks5;
import socks5.udp_ingress;
import socks5.udp_tunnel_authorization;

namespace relay::session_udp_detail {
    auto uot_read_framed(Session& session, socks5::UdpIngress& ingress,
        pro::proxy<TunnelFacade>& tunnel, socks5::UdpTunnelAuthorization& authorization, net::DatagramFraming framing,
        std::size_t outbound, net::ProxyAddress peer, socks5::UdpPeer const* alias, bool const* closing, Clock::time_point* touched)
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
                socks5::UdpPeer source{packet.destination.family == net::ProxyAddressFamily::ipv4 ? std::uint8_t{1} : std::uint8_t{4},
                    {}, packet.destination.port};
                std::copy_n(packet.destination.bytes.begin(), packet.destination.length, source.address.begin());
                while (active() && authorization.classify(source) == socks5::UdpTunnelReply::pending) {
                    ingress.changed().clear();
                    if (!active() || authorization.classify(source) != socks5::UdpTunnelReply::pending) break;
                    // complete_tunnel publishes the sender's decision. Rotation,
                    // alias eviction and shutdown wake this wait as well.
                    auto [error] = co_await ingress.changed().wait();
                    if (error) co_return;
                }
                if (active() && authorization.accepts(source)) {
                    while (active()) {
                        auto queued = ingress.queue_tunnel_reply(alias ? *alias : source, packet.payload, outbound);
                        if (!queued) co_return;
                        if (*queued != socks5::UdpReplyStatus::busy) {
                            if (touched && *queued == socks5::UdpReplyStatus::queued) *touched = Clock::now();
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
