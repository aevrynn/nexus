// A single packet transport instantiation for routed DNS, HTTP/3 and MASQUE.
export module cli.routed_packet_socket;
import relay;
export import net.packet_stream_socket;

export namespace cli {
    using RoutedPacketSocket = net::PacketStreamSocket<relay::PacketTunnel>;
}

template class net::PacketStreamSocket<relay::PacketTunnel>;
