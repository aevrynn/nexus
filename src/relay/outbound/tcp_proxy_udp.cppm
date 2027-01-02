// Drive a datagram socket coupled to a negotiated TCP control stream.
module;
#include "../../../include/nexus/protocol_packet_stream.h"
module relay:tcp_proxy_udp;
import std;
import capy;
import corosio;
import net.datagram_frame;
import net.udp_connect;
import platform.socket_options;
import relay.plugin;
import utility;
import :types;

namespace relay::tcp_proxy_detail {
    template<class Stream>
    class DatagramSocketRelay {
        nx_datagram_socket_v1 const& codec_;
        corosio::udp_socket socket_;
        corosio::endpoint relay_;
        net::DatagramOutputFrame response_;
        bool stopped_ = false;

    public:
        Stream control;
        DatagramSocketRelay(corosio::io_context& context, nx_datagram_socket_v1 const& codec)
            : codec_(codec), socket_(context) {}

        static auto normalize_v4_mapped(corosio::endpoint const& ep) noexcept -> corosio::endpoint {
            if (!ep.address().is_v6()) return ep;
            auto const bytes = ep.address().to_v6().to_bytes();
            if (std::ranges::all_of(std::span(bytes).first<10>(), [](auto b) { return b == 0; }) &&
                bytes[10] == 255 && bytes[11] == 255) {
                corosio::ipv4_address::bytes_type v4{};
                std::ranges::copy(std::span(bytes).last<4>(), v4.begin());
                return {corosio::ipv4_address(v4), ep.port()};
            }
            return ep;
        }

        auto set_peer(nx_socket_address const& address, corosio::endpoint control) -> bool {
            control = normalize_v4_mapped(control);
            if (address.ip.family == 6) {
                corosio::ipv6_address::bytes_type bytes{};
                std::ranges::copy(address.ip.bytes, bytes.begin());
                relay_ = {corosio::ipv6_address(bytes, address.scope_id), address.port};
            } else if (address.ip.family == 4 && !address.scope_id) {
                corosio::ipv4_address::bytes_type bytes{};
                std::copy_n(address.ip.bytes, bytes.size(), bytes.begin());
                relay_ = {corosio::ipv4_address(bytes), address.port};
            } else return false;
            relay_ = normalize_v4_mapped(relay_);
            if (relay_.address().is_unspecified()) relay_ = {control.address(), relay_.port()};
            return valid_destination(relay_);
        }
        auto bind(platform::SocketBinding const& binding, Clock::time_point deadline) {
            return net::prepare_udp_socket(socket_, relay_, &binding, deadline);
        }
        auto bind_protected(platform::SocketBinding binding, Clock::time_point deadline) {
            return net::prepare_protected_udp(socket_, relay_, std::move(binding), deadline);
        }

        auto stop() noexcept -> void {
            if (std::exchange(stopped_, true)) return;
            control.cancel();
            socket_.close();
        }

        // Detached from the tunnel. Keep both sockets alive until the pending
        // read drains and don't start a new read after an early cancellation.
        static auto monitor(std::shared_ptr<DatagramSocketRelay> relay) -> capy::task<> {
            if (relay->stopped_) co_return;
            utility::scope_exit guard{[&]() noexcept { relay->stop(); }};
            std::array<std::uint8_t, 1> unexpected;
            (void)co_await relay->control.read(unexpected);
        }

        auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            auto packet = net::parse_uot(bytes);
            if (stopped_ || !packet)
                co_return false;
            auto const view = packet->wire();
            nx_destination destination;
            destination.network = NX_UDP;
            destination.family = view.family;
            destination.length = static_cast<std::uint8_t>(view.address_size);
            destination.port = view.port;
            std::copy_n(view.address, view.address_size, destination.host);
            plugin::ControlBuffer<320> header(codec_.headroom);
            auto const count = codec_.header(&destination, header.get(), codec_.headroom);
            if (!count || count > codec_.headroom || count + view.payload_size > 65507) co_return false;
            std::array buffers{capy::const_buffer(header.get(), count), capy::const_buffer(view.payload, view.payload_size)};
            auto [error, sent] = co_await socket_.send_to(buffers, relay_);
            co_return !error && sent == count + view.payload_size && !stopped_;
        }

        auto read(std::span<std::uint8_t> output) -> capy::task<std::expected<std::size_t, std::string>> {
            if (output.empty()) co_return std::size_t{};
            if (stopped_) co_return std::unexpected("datagram relay closed");
            if (response_.pending()) co_return response_.drain(output);
            std::array<std::uint8_t, 65536> wire;
            for (;;) {
                corosio::endpoint source;
                auto [error, count] = co_await socket_.recv_from(capy::mutable_buffer(wire.data(), wire.size()), source);
                if (error || stopped_) co_return std::unexpected("datagram relay closed");
                if (source != relay_) continue;
                nx_destination packet{};
                std::size_t offset = 0;
                if (codec_.receive(wire.data(), count, &packet, &offset) != NX_READY ||
                    packet.network != NX_UDP || !packet.port || offset > count) continue;
                auto family = packet.family == 4 && packet.length == 4 ? net::ProxyAddressFamily::ipv4 :
                    packet.family == 6 && packet.length == 16 ? net::ProxyAddressFamily::ipv6 :
                    net::ProxyAddressFamily::domain;
                if (family == net::ProxyAddressFamily::domain && (packet.family || !packet.length)) continue;
                net::AddressView address{family, {packet.host, packet.length}, packet.port};
                if (auto n = response_.deliver({address, std::span(wire).subspan(offset, count - offset)}, output)) co_return n;
            }
        }
    };
}
