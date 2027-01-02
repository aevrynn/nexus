// Shared SOCKS5 UDP slot types, packet helpers, and framed reader declaration.
module relay:session_udp_types;
import std;
import capy;
import corosio;
import proxy.v5;
import net.datagram_frame;
import socks5;
import socks5.udp_ingress;
import socks5.udp_tunnel_authorization;
import net.packet_channel;
import net.stream_datagrams;
import :types;
import :tunnel_facade;
import :session_interface;

namespace relay::session_udp_detail {
    using ChannelStream=net::stream_datagrams::MultiplexStream<pro::proxy<TunnelFacade>>;

    struct UotSlot {
        std::size_t outbound = 1;
        pro::proxy<TunnelFacade> tunnel;
        socks5::UdpTunnelAuthorization authorization;
        net::DatagramFraming framing;
        ChannelStream packet_stream;
        std::unique_ptr<net::PacketChannel<ChannelStream>> channel;
        std::uint64_t handover = 0;
        bool ready = false, rotating = false, reader_active = false;
        capy::async_event readiness, reader_done;
    };

    inline constexpr std::size_t routed_udp_slots = 4096;
    inline constexpr std::size_t fixed_udp_slots = 512;
    inline constexpr std::size_t alias_udp_slots = 512;
    inline constexpr std::size_t ordinary_udp_slots = routed_udp_slots + fixed_udp_slots;

    inline auto packet_address(socks5::UdpPeer peer) -> net::ProxyAddress {
        net::ProxyAddress out;
        out.family = peer.address_type == 1 ? net::ProxyAddressFamily::ipv4 : net::ProxyAddressFamily::ipv6;
        out.length = peer.address_type == 1 ? 4 : 16;
        out.port = peer.port;
        std::copy_n(peer.address.begin(), out.length, out.bytes.begin());
        return out;
    }

    struct UdpResolution {
        bool active = false, canceled = false;
        Clock::time_point deadline{};
    };

    auto uot_read_framed(Session& session, socks5::UdpIngress& ingress,
        pro::proxy<TunnelFacade>& tunnel, socks5::UdpTunnelAuthorization& authorization, net::DatagramFraming framing,
        std::size_t outbound, net::ProxyAddress peer, socks5::UdpPeer const* alias = nullptr, bool const* closing = nullptr,
        Clock::time_point* touched = nullptr) -> capy::task<>;
}
