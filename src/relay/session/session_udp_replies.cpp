// Addressed datagram reader shared by ordinary and FakeIP UDP streams.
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
    template<bool Native>
    auto read_replies(Session& session, net::associated_udp::UdpIngress& ingress,
        pro::proxy<TunnelFacade>& tunnel, net::UdpAuthorization& authorization, net::DatagramFraming framing,
        net::NativePacketPort native, std::size_t outbound, net::ProxyAddress peer,
        net::associated_udp::UdpPeer const* alias, bool const* closing, Clock::time_point* touched)
        -> capy::task<> {
        auto active = [&] { return !session.closed && !ingress.closed() && (!closing || !*closing); };
        struct Framed {
            net::DatagramDecoder decoder;
            std::array<std::uint8_t, 16384> bytes;
            std::size_t offset = 0, end = 0;
            Framed(net::DatagramFraming framing, net::ProxyAddress const& peer) : decoder(framing, peer) {}
        };
        std::optional<std::conditional_t<Native, std::monostate, Framed>> framed;
        if constexpr (!Native) framed.emplace(framing, peer);
        while (active()) {
            net::DatagramResult decoded;
            std::optional<net::DatagramView> packet;
            if constexpr (Native) {
                packet = co_await native.receive();
                if (!packet || !active()) co_return;
            } else {
                if (framed->offset == framed->end) {
                    auto result = co_await tunnel->read(framed->bytes);
                    if (!result || !*result || *result > framed->bytes.size() || !active()) co_return;
                    framed->offset = 0;
                    framed->end = *result;
                }
                decoded = framed->decoder.next(std::span(framed->bytes).first(framed->end).subspan(framed->offset));
                framed->offset += decoded.consumed;
                if (decoded.status == net::DatagramStatus::incomplete) {
                    framed->offset = framed->end;
                    continue;
                }
                if (decoded.status != net::DatagramStatus::accepted) co_return;
                packet = net::DatagramView{net::address_view(decoded.destination), decoded.payload};
            }
            auto const& address = packet->destination;
            if (address.family == net::ProxyAddressFamily::domain) co_return;
            net::UdpEndpoint source{address.family == net::ProxyAddressFamily::ipv4 ? std::uint8_t{4} : std::uint8_t{6},
                {}, address.port};
            std::ranges::copy(address.bytes, source.address.begin());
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
                    auto queued = ingress.queue_tunnel_reply(reply_peer, packet->payload, outbound);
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

    auto read_addressed_replies(Session& session, net::associated_udp::UdpIngress& ingress,
        pro::proxy<TunnelFacade>& tunnel, net::UdpAuthorization& authorization, net::DatagramFraming framing,
        net::NativePacketPort native, std::size_t outbound, net::ProxyAddress peer,
        net::associated_udp::UdpPeer const* alias, bool const* closing, Clock::time_point* touched) -> capy::task<> {
        if (native)
            return read_replies<true>(session, ingress, tunnel, authorization, framing, native, outbound, peer, alias, closing, touched);
        return read_replies<false>(session, ingress, tunnel, authorization, framing, native, outbound, peer, alias, closing, touched);
    }
}
