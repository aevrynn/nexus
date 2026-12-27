module relay:stream_datagrams;
import std;
import capy;
import corosio;
import net.udp_socket;
import net.stream_datagrams;
import net.stream_datagram_reply;
import xudp.client_io;
import :types;
import :session_interface;
import :internal_decls;

namespace relay {
    using DatagramAssociation = net::stream_datagrams::Association<Session>;

    struct UdpDomainResolver {
        Session& session;
        io::io_context& context;
        net::UdpEndpoint const* source = nullptr;
        auto operator()(std::string name, std::uint16_t port, Clock::time_point deadline) const {
            return resolve_udp_domain(session, context, std::move(name), port, deadline, source);
        }
    };
}

// Instantiate the session-only state machines before the inbound adapters.
// The transparent proxy still specializes routing for its target filter.
template class xudp::ClientIo<net::stream_datagrams::MultiplexStream<relay::DatagramAssociation::Tunnel>>;
template auto net::stream_datagrams::forward(relay::DatagramAssociation&, std::size_t, net::UdpEndpoint,
    std::span<std::uint8_t const>, std::chrono::steady_clock::time_point) -> capy::task<bool>;
template auto net::stream_datagrams::timeout(relay::DatagramAssociation&) -> capy::task<capy::results<>>;
template auto net::stream_datagrams::route_packet(relay::DatagramAssociation&, relay::DatagramAssociation::Packet&,
    relay::UdpDomainResolver&, std::nullptr_t) -> capy::task<net::stream_datagrams::PacketAction>;

template auto net::stream_datagrams::download(relay::DatagramAssociation&,net::stream_datagrams::AsyncReplies)
    -> capy::task<capy::results<>>;
template auto net::stream_datagrams::tunnel_download(relay::DatagramAssociation&,std::size_t,net::stream_datagrams::AsyncReplies)
    -> capy::task<capy::results<>>;
template auto net::stream_datagrams::process_packets<false>(relay::DatagramAssociation&,relay::UdpDomainResolver&,
    std::nullptr_t,net::stream_datagrams::AsyncReplies) -> capy::task<capy::results<>>;
template auto net::stream_datagrams::process_packets<true>(relay::DatagramAssociation&,relay::UdpDomainResolver&,
    std::nullptr_t,net::stream_datagrams::AsyncReplies) -> capy::task<capy::results<>>;
