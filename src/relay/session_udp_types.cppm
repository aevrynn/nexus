// Shared SOCKS5 UDP slot types, UOT/XUDP helpers, and framed reader declaration.
module relay:session_udp_types;
import std;
import capy;
import corosio;
import proxy.v4;
import net.datagram_frame;
import socks5;
import socks5.udp_ingress;
import socks5.udp_tunnel_authorization;
import uot;
import xudp;
import xudp.client_io;
#ifdef NEXUS_ENABLE_VLESS
import net.stream_datagrams;
#endif
import :types;
import :tunnel_facade;
import :session_interface;

namespace relay::session_udp_detail {
#ifdef NEXUS_ENABLE_VLESS
    using XudpStream=net::stream_datagrams::MultiplexStream<pro::proxy<TunnelFacade>>;
#endif

    struct UotSlot {
        std::size_t outbound = 1;
        pro::proxy<TunnelFacade> tunnel;
        socks5::UdpTunnelAuthorization authorization;
        net::DatagramFraming framing;
#ifdef NEXUS_ENABLE_VLESS
        XudpStream xudp_stream;
        std::unique_ptr<xudp::ClientIo<XudpStream>> xudp_client;
        std::uint16_t xudp_session = 0;
        xudp::GlobalId xudp_id{};
#endif
        bool ready = false, rotating = false, reader_active = false;
        capy::async_event readiness, reader_done;
    };

    inline constexpr std::size_t routed_udp_slots = 4096;
    inline constexpr std::size_t fixed_udp_slots = 512;
    inline constexpr std::size_t alias_udp_slots = 512;
    inline constexpr std::size_t ordinary_udp_slots = routed_udp_slots + fixed_udp_slots;

    inline auto uot_address(socks5::UdpPeer peer) -> uot::Address {
        uot::Address out;
        out.family = peer.address_type == 1 ? uot::Family::ipv4 : uot::Family::ipv6;
        out.length = peer.address_type == 1 ? 4 : 16;
        out.port = peer.port;
        std::copy_n(peer.address.begin(), out.length, out.bytes.begin());
        return out;
    }

#ifdef NEXUS_ENABLE_VLESS
    inline auto xudp_address(socks5::UdpPeer peer) -> xudp::Address {
        xudp::Address out;
        out.family = peer.address_type == 1 ? xudp::Family::ipv4 : xudp::Family::ipv6;
        out.length = peer.address_type == 1 ? 4 : 16;
        out.port = peer.port;
        std::copy_n(peer.address.begin(), out.length, out.bytes.begin());
        return out;
    }
#endif

    struct UdpResolution {
        bool active = false, canceled = false;
        Clock::time_point deadline{};
    };

    auto uot_read_framed(Session& session, socks5::UdpIngress& ingress,
        pro::proxy<TunnelFacade>& tunnel, socks5::UdpTunnelAuthorization& authorization, net::DatagramFraming framing,
        std::size_t outbound, net::ProxyAddress peer, socks5::UdpPeer const* alias = nullptr, bool const* closing = nullptr,
        Clock::time_point* touched = nullptr) -> capy::task<>;
}
