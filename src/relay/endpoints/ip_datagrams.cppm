module;
#include "../../../include/nexus/protocol_ip.h"
module relay:ip_datagrams;
import std;
import capy;
import corosio;
import net.udp_socket;
import platform.socket_options;
import :types;
import :tunnel_facade;
import :session_interface;
import :route_interface;
import :ip_datagram_detour;

namespace relay::endpoints {
    // Per-worker packet transport. Each family shares one protected socket.
    // close() cancels both directions. The owning driver joins run_rx and any
    // outstanding flush before destroying the worker and the socket storage.
    class IpDatagrams {
        io::io_context& context_;
        platform::SocketBinding binding_;
        TunnelFactory const* via_;
        std::stop_source& stop_;
        capy::async_event& wake_;
        std::optional<io::udp_socket> v4_, v6_;
        std::unique_ptr<IpDatagramDetour> detour_;
        std::vector<nx_socket_address> resolved_;
        std::vector<net::UdpEndpoint> physical_;
        bool closed_ = false;
        std::size_t burst_ = 0;

        auto stopped(this IpDatagrams const& self) noexcept -> bool {
            return self.closed_ || self.stop_.stop_requested();
        }
        auto read_direct(this IpDatagrams& self, io::udp_socket&, nx_ip_udp_v1 const&, void*)
            -> capy::task<capy::results<>>;
        auto read_detour(this IpDatagrams& self, nx_ip_udp_v1 const&, void*)
            -> capy::task<capy::results<>>;

    public:
        IpDatagrams(io::io_context& io, platform::SocketBinding binding, TunnelFactory const* via,
                    std::stop_source& stop, capy::async_event& wake)
            : context_(io), binding_(std::move(binding)), via_(via), stop_(stop), wake_(wake) {}
        IpDatagrams(IpDatagrams const&) = delete;
        auto operator=(IpDatagrams const&) -> IpDatagrams& = delete;
        ~IpDatagrams() { close(); }

        [[nodiscard]] auto connect(this IpDatagrams& self, Session&, DnsSlot&, Clock::time_point,
                                   std::optional<std::size_t> bootstrap, std::span<nx_destination const>)
            -> capy::task<bool>;
        [[nodiscard]] auto resolved(this IpDatagrams const& self) noexcept -> std::span<nx_socket_address const> {
            return self.resolved_;
        }
        [[nodiscard]] auto resolved_peers(this IpDatagrams const& self) noexcept -> std::span<net::UdpEndpoint const> {
            return self.physical_;
        }
        auto run_rx(this IpDatagrams& self, nx_ip_port_v1 const&, void*) -> capy::task<capy::results<>>;
        [[nodiscard]] auto flush_tx(this IpDatagrams& self, nx_ip_port_v1 const&, void*) -> capy::task<bool>;
        auto close(this IpDatagrams& self) noexcept -> void;
    };
}
