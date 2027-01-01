module relay:ip_datagram_detour;
import std;
import capy;
import corosio;
import proxy.v5;
import net.datagram_frame;
import net.packet_stream_socket;
import net.udp_socket;
import :types;
import :tunnel_facade;
import :session_interface;
import :lower_packet_stream;

namespace relay::endpoints {
    // If the lower transport supports unconnected datagrams, preserve source
    // and destination on every packet so an authenticated endpoint may roam.
    struct IpDatagramDetour {
        net::UdpEndpoint physical{};
        std::vector<net::UdpEndpoint> paths;
        LowerPacketStream stream;
        net::PacketStreamSocket<LowerPacketStream, true> socket;
        io::endpoint peer;
        bool closed{};

        IpDatagramDetour(Session const& parent, io::io_context& context, io::endpoint remote)
            : stream(parent, context, &physical), socket(context), peer(remote) {
            stream.session.physical_peers = &paths;
        }
        ~IpDatagramDetour() { close(); }

        [[nodiscard]] auto connect(this IpDatagramDetour& self, TunnelFactory const& factory,
                                   io::io_context& context, Clock::time_point deadline) -> capy::task<bool> {
            auto& stream = self.stream;
            stream.tunnel = factory(stream.session, context, false);
            if (!stream.tunnel) co_return false;
            auto transport = stream.tunnel->packet_transport();
            if (transport.kind == net::PacketTransportKind::none) co_return false;
            bool fixed = factory.packet_fixed_peer ||
                (transport.kind == net::PacketTransportKind::framed && transport.framing.connected);
            auto status = fixed
                ? co_await stream.tunnel->connect_packets(net::packet_peer_address(self.peer), deadline)
                : co_await stream.tunnel->connect_packets(deadline);
            if (self.closed || status != TunnelConnectResult::connected ||
                !self.socket.attach(stream, transport, self.peer, fixed)) co_return false;
            stream.session.physical_peer = nullptr;
            stream.session.physical_peers = nullptr;
            co_return co_await self.socket.prepare(deadline);
        }

        auto close(this IpDatagramDetour& self) noexcept -> void {
            if (std::exchange(self.closed, true)) return;
            self.socket.close();
            self.stream.cancel();
        }
    };
}
