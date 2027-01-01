module cli.dns_transports;
import std;

namespace cli {
    auto bind_mdns_ipv4_interface(std::uintptr_t, std::string const&) noexcept -> bool {
        return true;
    }
}
