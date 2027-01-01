module;
#include <nexus/protocol_ip.h>
module plugin.openvpn.client;
import std;
import plugin.openvpn.tunnel;

namespace ovpn {
    namespace {
        [[nodiscard]] auto width(V4 const& mask) noexcept -> std::optional<std::uint8_t> {
            auto bits = read_be<std::uint32_t>(mask);
            auto count = std::countl_one(bits);
            if (count + std::countr_zero(bits) != 32) return std::nullopt;
            return static_cast<std::uint8_t>(count);
        }

        template<std::size_t N>
        [[nodiscard]] auto address(std::array<std::uint8_t, N> const& bytes, std::uint8_t prefix) -> nx_ip_prefix {
            nx_ip_prefix result{};
            result.address.family = N == 4 ? 4 : 6;
            std::ranges::copy(bytes, result.address.bytes);
            result.prefix = prefix;
            return result;
        }

        auto append(std::vector<nx_option_text>& out, std::vector<std::string> const& values) -> void {
            for (auto const& s : values) out.push_back({s.data(), s.size()});
        }
    }

    auto Client::publish(PushConfig const& push) -> bool {
        auto addresses = cfg_.client->local;
        auto replace = [&](nx_ip_prefix ip) {
            auto match = std::ranges::find_if(addresses, [&](auto const& entry) {
                return entry.address.family == ip.address.family;
            });
            if (match == addresses.end()) addresses.push_back(ip);
            else *match = ip;
        };
        if (push.local_v4) {
            auto bits = push.topology_subnet && push.netmask_v4 ? width(*push.netmask_v4).value_or(32) : 32;
            replace(address(*push.local_v4, static_cast<std::uint8_t>(bits)));
        }
        if (push.local_v6) replace(address(*push.local_v6, push.prefix_v6));
        std::vector<nx_ip_route> routes;
        routes.reserve(push.routes_v4.size() + push.routes_v6.size());
        for (auto const& route : push.routes_v4)
            if (auto bits = width(route.netmask)) routes.push_back({.start = address(route.network, *bits)});
        for (auto const& route : push.routes_v6)
            routes.push_back({.start = address(route.network, route.prefix_len)});

        std::vector<nx_option_text> dns, domains;
        for (auto const& server : push.dns_servers_v2) append(dns, server.addresses);
        if (dns.empty()) append(dns, push.dns_servers);
        append(domains, push.dns_search_domains_v2.empty() ? push.search_domains : push.dns_search_domains_v2);
        auto flags = (push.redirect_gateway ? NX_IP_DEFAULT_V4 : 0u) |
                     (push.redirect_gateway_v6 ? NX_IP_DEFAULT_V6 : 0u) |
                     (domains.empty() ? NX_IP_DEFAULT_DNS : 0u);
        auto mtu = std::clamp<std::uint16_t>(push.mtu.value_or(host_.mtu ? host_.mtu : cfg_.handshake.tun_mtu), 576, 1500);
        nx_ip_network network{
            .revision = 1, .mtu = mtu, .flags = flags,
            .addresses = addresses.data(), .address_count = addresses.size(),
            .include = routes.data(), .include_count = routes.size(),
            .outer_peers = peer_ ? &*peer_ : nullptr, .outer_peer_count = peer_ ? 1u : 0u,
            .dns_servers = dns.data(), .dns_server_count = dns.size(),
            .search_domains = domains.data(), .search_domain_count = domains.size(),
        };
        return host_.publish(host_.context, generation_, &network) == 0;
    }
}
