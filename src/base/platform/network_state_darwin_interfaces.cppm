module;
#include <cerrno>
#include <cstddef>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>

module platform.network_state:darwin_interfaces;
import std;
import platform.network_state;

namespace platform::network::darwin {
    inline auto strip_kame_scope(std::array<std::uint8_t, 16>& addr) noexcept -> void {
        bool const link_local = addr[0] == 0xfeu && (addr[1] & 0xc0u) == 0x80u;
        bool const link_mcast = addr[0] == 0xffu && (addr[1] & 0x0fu) == 0x02u;
        if (link_local || link_mcast) {
            addr[2] = 0;
            addr[3] = 0;
        }
    }

    inline auto netmask_prefix(sockaddr const* mask, int family,
        std::size_t avail_bytes = std::numeric_limits<std::size_t>::max()) noexcept -> std::uint8_t {
        if (!mask || avail_bytes < 2) return family == AF_INET ? 32 : 128;
        std::size_t const bounded = std::min<std::size_t>(mask->sa_len, avail_bytes);
        if (bounded == 0) return 0;
        if (mask->sa_family != 0 && mask->sa_family != family) return family == AF_INET ? 32 : 128;
        std::size_t const addr_off = family == AF_INET
            ? offsetof(sockaddr_in, sin_addr) : offsetof(sockaddr_in6, sin6_addr);
        std::size_t const max_len = family == AF_INET ? 4u : 16u;
        if (bounded <= addr_off) return 0;
        std::size_t const len = std::min<std::size_t>(max_len, bounded - addr_off);
        auto const* bytes = reinterpret_cast<std::uint8_t const*>(mask) + addr_off;
        std::uint8_t prefix = 0;
        for (std::size_t i = 0; i < len; ++i) {
            if (bytes[i] == 0xff) { prefix += 8; continue; }
            for (int b = 7; b >= 0 && (bytes[i] & (1u << b)); --b) ++prefix;
            break;
        }
        return prefix;
    }

    auto find_or_add_link(std::vector<Link>& links, std::uint32_t index, std::string_view name,
        unsigned int flags, auto const& is_wifi) -> void {
        for (auto& existing : links) {
            if (existing.index == index) {
                existing.flags |= ((flags & IFF_UP) ? constants::iff_up : 0u) |
                                  ((flags & IFF_RUNNING) ? constants::iff_lower_up : 0u);
                return;
            }
        }
        Link link{};
        link.index = index;
        link.name = std::string(name);
        link.flags = ((flags & IFF_UP) ? constants::iff_up : 0u) |
                     ((flags & IFF_RUNNING) ? constants::iff_lower_up : 0u);
        if (link.name.starts_with("pdp_ip")) link.kind = "wwan";
        else if (is_wifi(link.name)) link.kind = "wlan";
        links.push_back(std::move(link));
    }

    using InterfaceRoutes = std::vector<std::pair<std::uint32_t, std::uint8_t>>;

    auto read_interfaces(Snapshot& candidate, auto const& is_wifi, auto const& eligible)
        -> std::expected<InterfaceRoutes, MonitorFailure> {
        struct ifaddrs* list = nullptr;
        if (::getifaddrs(&list) != 0)
            return fail_monitor(MonitorError::system, {errno, std::generic_category()});
        std::unique_ptr<ifaddrs, decltype(&::freeifaddrs)> owner(list, ::freeifaddrs);
        InterfaceRoutes routed;
        for (auto* cur = list; cur; cur = cur->ifa_next) {
            if (!cur->ifa_name || !cur->ifa_addr) continue;
            unsigned int idx = ::if_nametoindex(cur->ifa_name);
            if (idx == 0) continue;
            find_or_add_link(candidate.links, idx, cur->ifa_name, cur->ifa_flags, is_wifi);
            int fam = cur->ifa_addr->sa_family;
            if (fam != AF_INET && fam != AF_INET6) continue;
            Address addr{};
            addr.index = idx;
            addr.family = (fam == AF_INET) ? constants::af_inet : constants::af_inet6;
            addr.prefix = netmask_prefix(cur->ifa_netmask, fam);
            if (fam == AF_INET) {
                auto const* s4 = reinterpret_cast<sockaddr_in const*>(cur->ifa_addr);
                std::memcpy(addr.local.data(), &s4->sin_addr, 4);
                addr.scope = constants::rt_scope_universe;
            } else {
                auto const* s6 = reinterpret_cast<sockaddr_in6 const*>(cur->ifa_addr);
                std::memcpy(addr.local.data(), &s6->sin6_addr, 16);
                strip_kame_scope(addr.local);
                addr.scope = IN6_IS_ADDR_LINKLOCAL(&s6->sin6_addr) ? 253 : constants::rt_scope_universe;
            }
            candidate.addresses.push_back(addr);
            if (!(cur->ifa_flags & IFF_LOOPBACK) && (cur->ifa_flags & IFF_UP) &&
                (cur->ifa_flags & IFF_RUNNING) && addr.scope == constants::rt_scope_universe &&
                eligible(std::string_view(cur->ifa_name))) {
                routed.emplace_back(idx, addr.family);
            }
        }
        return routed;
    }

    inline auto finish_snapshot(Snapshot& candidate, InterfaceRoutes const& routed, std::uint32_t def_idx)
        -> Link const* {
        if (candidate.routes.empty()) {
            for (auto [idx, fam] : routed) {
                Route route{};
                route.family = fam;
                route.index = idx;
                route.table = constants::rt_table_main;
                route.type = constants::rtn_unicast;
                route.scope = constants::rt_scope_universe;
                candidate.routes.push_back(route);
            }
        }
        std::ranges::sort(candidate.links, {}, &Link::index);
        if (!def_idx && !routed.empty()) def_idx = routed.front().first;
        if (!def_idx) return nullptr;
        candidate.default_interface_index = def_idx;
        auto const* link = candidate.find_link(def_idx);
        if (link) candidate.default_network_type = infer_network_type(*link);
        return link;
    }
}
