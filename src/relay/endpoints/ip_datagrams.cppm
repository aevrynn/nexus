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
        struct Family {
            capy::async_event ready;
            // Socket storage stays owned here until both borrowed I/O
            // operations have resumed, even after the socket is closed.
            std::optional<io::udp_socket> socket;
            bool active = false;
            bool retiring = false;
            bool reading = false;
            bool writing = false;
        };
        std::array<Family,2> families_;
        capy::async_event retry_ready_;
        std::unique_ptr<IpDatagramDetour> detour_;
        std::vector<nx_socket_address> resolved_;
        std::vector<net::UdpEndpoint> physical_;
        std::vector<std::vector<net::UdpEndpoint>> peer_paths_;
        std::deque<std::size_t> pending_;
        bool lost_ = false;
        bool closed_ = false;
        std::size_t burst_ = 0;

        auto stopped(this IpDatagrams const& self) noexcept -> bool {
            return self.closed_ || self.stop_.stop_requested();
        }
        auto read_direct(this IpDatagrams& self, bool ipv6, nx_ip_udp_v2 const&, void*)
            -> capy::task<capy::results<>>;
        auto read_detour(this IpDatagrams& self, nx_ip_udp_v2 const&, void*)
            -> capy::task<capy::results<>>;
        auto resolve(this IpDatagrams& self, Session&, DnsSlot&, Clock::time_point,
                     std::optional<std::size_t>, nx_destination const&)
            -> capy::task<std::optional<std::vector<io::endpoint>>>;
        auto select(this IpDatagrams& self, Session&, DnsSlot&, Clock::time_point,
                    std::size_t index,std::span<io::endpoint const>) -> capy::task<nx_socket_address>;
        auto retire(this IpDatagrams& self,bool ipv6) -> void;
        auto release_retired(this IpDatagrams& self,Family&) noexcept -> void;
        auto read_socket(this IpDatagrams& self,io::udp_socket&,nx_ip_udp_v2 const&,void*) -> capy::task<bool>;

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
        [[nodiscard]] auto resolved_peers(this IpDatagrams& self) -> std::span<net::UdpEndpoint const> {
            if (self.direct()) {
                self.physical_.clear();
                for (auto const& paths:self.peer_paths_)
                    self.physical_.insert(self.physical_.end(),paths.begin(),paths.end());
            }
            return self.physical_;
        }
        [[nodiscard]] auto direct(this IpDatagrams const& self) noexcept -> bool { return !self.via_; }
        [[nodiscard]] auto lost_paths(this IpDatagrams& self) noexcept -> bool { return std::exchange(self.lost_,false); }
        [[nodiscard]] auto needs_retry(this IpDatagrams const& self) noexcept -> bool {
            return !self.pending_.empty();
        }
        auto activate_sockets(this IpDatagrams& self) noexcept -> void {
            for (auto& family:self.families_)
                if (family.socket && !family.retiring && !std::exchange(family.active,true)) family.ready.set();
        }
        auto await_retry(this IpDatagrams& self,Clock::time_point) -> capy::task<bool>;
        auto retry(this IpDatagrams& self, Session&, DnsSlot&, Clock::time_point,
                   std::optional<std::size_t>, std::span<nx_destination const>) -> capy::task<bool>;
        auto run_rx(this IpDatagrams& self, nx_ip_port_v1 const&, void*) -> capy::task<capy::results<>>;
        [[nodiscard]] auto flush_tx(this IpDatagrams& self, nx_ip_port_v1 const&, void*) -> capy::task<bool>;
        auto close(this IpDatagrams& self) noexcept -> void;
    };
}
