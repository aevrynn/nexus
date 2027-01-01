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
        ip_mreqn mreq{};
        mreq.imr_ifindex = static_cast<int>(ifidx);
        return ::setsockopt(static_cast<int>(native_socket), IPPROTO_IP, IP_MULTICAST_IF, &mreq, sizeof(mreq)) == 0;
    }
}
