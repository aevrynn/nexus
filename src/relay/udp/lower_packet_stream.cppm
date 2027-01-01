module relay:lower_packet_stream;
import std;
import proxy.v4;
import net.datagram_frame;
import net.packet_stream_socket;
import net.udp_socket;
import net.unified_datagram;
import capy;
import corosio;
import :types;
import :tunnel_facade;
import :session_interface;

namespace relay {
    // The lower tunnel and session outlive the socket that borrows this stream.
    struct LowerPacketStream {
        Session session;
        pro::proxy<TunnelFacade> tunnel;
        explicit LowerPacketStream(io::io_context& ctx) : session(ctx) {}
        explicit LowerPacketStream(Session const& parent, io::io_context& ctx,
                                   net::UdpEndpoint* physical_peer = nullptr) : session(ctx) {
            session.physical_peer = physical_peer;
            session.dns = parent.dns;
            session.local_dns = parent.local_dns;
            session.route_snapshot = parent.route_snapshot;
#ifdef NEXUS_ENABLE_FAKEIP
            session.fakeip = parent.fakeip;
            session.fakeip_view = parent.fakeip_view;
#endif
            session.tunnel_factories = parent.tunnel_factories;
            session.direct_tcp_options = parent.direct_tcp_options;
            session.started = parent.started;
            session.handshake_deadline = parent.handshake_deadline;
        }
        ~LowerPacketStream() { cancel(); }
        auto send(std::span<std::uint8_t const> bytes) { return tunnel->send(bytes); }
        auto read(std::span<std::uint8_t> bytes) { return tunnel->read(bytes); }
        auto cancel() noexcept -> void {
            if (tunnel) tunnel->cancel();
            session.close();
        }
        auto connect(TunnelFactory const& factory, io::io_context& ctx, net::UnifiedDatagramSocket& socket,
                     io::endpoint peer, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            if (session.closed || tunnel) co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            auto stop = co_await capy::this_coro::stop_token;
            std::stop_callback canceled(stop, [this]() noexcept { cancel(); });
            if (session.closed) co_return TunnelConnectResult::failed;
            tunnel = factory(session, ctx, false);
            if (!tunnel) co_return TunnelConnectResult::failed;
            auto transport = tunnel->packet_transport();
            if (transport.kind == net::PacketTransportKind::none) co_return TunnelConnectResult::failed;
            auto connected = co_await tunnel->connect_packets(net::packet_peer_address(peer), deadline);
            if (connected != TunnelConnectResult::connected) co_return connected;
            if (session.closed || !socket.attach_detour(*this, transport, peer)) co_return TunnelConnectResult::failed;
            if (co_await socket.prepare_detour(deadline) && !session.closed) co_return TunnelConnectResult::connected;
            co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
        }
    };
}
