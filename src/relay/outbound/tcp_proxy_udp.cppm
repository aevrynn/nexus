// SOCKS5 UDP relay helper shared by TCP proxy outbound tunnels.
module relay:tcp_proxy_udp;
import std;
import capy;
import corosio;
import net.datagram_frame;
import net.udp_connect;
import platform.socket_options;
import socks5;
import utility;
import :types;

namespace relay::tcp_proxy_detail {
    template<class Stream>
    class SocksUdpRelay {
        corosio::udp_socket socket_;
        corosio::endpoint relay_;
        net::DatagramOutputFrame response_;
        bool stopped_ = false;

    public:
        Stream control;
        explicit SocksUdpRelay(corosio::io_context& context) : socket_(context) {}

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

        auto set_peer(socks5::UdpPeer const& address, corosio::endpoint control) -> bool {
            control = normalize_v4_mapped(control);
            if (address.address_type == 4)
                relay_ = {corosio::ipv6_address(address.address), address.port};
            else {
                corosio::ipv4_address::bytes_type bytes{};
                std::copy_n(address.address.begin(), bytes.size(), bytes.begin());
                relay_ = {corosio::ipv4_address(bytes), address.port};
            }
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
        static auto monitor(std::shared_ptr<SocksUdpRelay> relay) -> capy::task<> {
            if (relay->stopped_) co_return;
            utility::scope_exit guard{[&]() noexcept { relay->stop(); }};
            std::array<std::uint8_t, 1> unexpected;
            (void)co_await relay->control.read(unexpected);
        }

        auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            auto packet = net::parse_uot(bytes);
            if (stopped_ || !packet)
                co_return false;
            auto const& target = packet->destination;
            socks5::UdpDatagram datagram;
            datagram.address_type = target.family == net::ProxyAddressFamily::ipv4 ? 1 :
                target.family == net::ProxyAddressFamily::ipv6 ? 4 : 3;
            std::ranges::copy(target.bytes, datagram.address.begin());
            datagram.address_length = static_cast<std::uint8_t>(target.bytes.size());
            datagram.port = target.port;
            datagram.data = packet->payload;
            auto wire = socks5::encode_udp_datagram(datagram);
            if (!wire || wire->size() > 65507) co_return false;
            auto [error, size] = co_await socket_.send_to(capy::const_buffer(wire->data(), wire->size()), relay_);
            co_return !error && size == wire->size() && !stopped_;
        }

        auto read(std::span<std::uint8_t> output) -> capy::task<std::expected<std::size_t, std::string>> {
            if (output.empty()) co_return std::size_t{};
            if (stopped_) co_return std::unexpected("SOCKS5 UDP relay closed");
            if (response_.pending()) co_return response_.drain(output);
            std::array<std::uint8_t, 65536> wire;
            for (;;) {
                corosio::endpoint source;
                auto [error, count] = co_await socket_.recv_from(capy::mutable_buffer(wire.data(), wire.size()), source);
                if (error || stopped_) co_return std::unexpected("SOCKS5 UDP relay closed");
                if (source != relay_) continue;
                auto packet = socks5::parse_udp_datagram(std::span(wire).first(count));
                if (!packet || !packet->port) continue;
                auto family = packet->address_type == 1 ? net::ProxyAddressFamily::ipv4 :
                    packet->address_type == 4 ? net::ProxyAddressFamily::ipv6 : net::ProxyAddressFamily::domain;
                net::AddressView source_address{family, {packet->address.data(), packet->address_length}, packet->port};
                if (auto n = response_.deliver({source_address, packet->data}, output)) co_return n;
            }
        }
    };
}
