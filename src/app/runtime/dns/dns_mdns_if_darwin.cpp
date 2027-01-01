module;
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>

module cli.dns_transports;
import std;

namespace cli {
    auto bind_mdns_ipv4_interface(std::uintptr_t native_socket, std::string const& iface) noexcept -> bool {
        unsigned const ifidx = ::if_nametoindex(iface.c_str());
        if (ifidx == 0) return false;
        std::uint32_t const bound_idx = ifidx;
        return ::setsockopt(static_cast<int>(native_socket), IPPROTO_IP, IP_BOUND_IF, &bound_idx, sizeof(bound_idx)) == 0;
    }
}
