// Convert a complete, borrowed IP lease before changing mux or device state.
module;
#include "../../../include/nexus/protocol_ip.h"
module relay:plugin_ip_network;
import std;
import platform.ip_address;
import net.udp_socket;
import relay.l3_mux;
import :raw_l3_host;

namespace relay::endpoints::ip_detail {
    template<class T>
    auto valid_array(T const* items, std::size_t count) noexcept -> bool {
        return !count || (items && count <= std::size_t{PTRDIFF_MAX} / sizeof(T));
    }

    auto bytes(nx_ip_address const& ip) noexcept -> std::span<std::uint8_t const> {
        return {ip.bytes, ip.family == 4 ? 4u : ip.family == 6 ? 16u : 0u};
    }

    auto usable_address(nx_ip_address const& ip) noexcept -> bool {
        if (ip.family == 4) return ip.bytes[0] && ip.bytes[0] < 224;
        return ip.family == 6 && ip.bytes[0] != 255 &&
               std::ranges::any_of(ip.bytes, [](auto b) { return b != 0; });
    }

    // Reject malformed or misdirected packets before selecting a local flow.
    // A system TUN can receive traffic routed to other local interfaces.
    auto valid_packet(nx_ip_packet const& packet, L3Endpoint const& local, bool system) noexcept -> bool {
        if (!packet.data || packet.length < 20 || packet.length > local.mtu ||
            packet.family != packet.data[0] >> 4) return false;
        auto p = std::span(packet.data, packet.length);
        auto u16 = [&](std::size_t off) { return std::size_t{p[off]} * 256 + p[off + 1]; };
        if (packet.family == 4) {
            auto h = (p[0] & 15u) * 4u;
            return h >= 20 && h <= packet.length && u16(2) == packet.length &&
                (system || (local.has_v4 && std::ranges::equal(p.subspan(16, 4), local.local_v4)));
        }
        return packet.family == 6 && packet.length >= 40 && u16(4) + 40 == packet.length &&
            (system || (local.has_v6 && std::ranges::equal(p.subspan(24, 16), local.local_v6)));
    }

    // Decompose an inclusive range into aligned CIDRs. This also handles the
    // all-address range without overflowing a native integer at its end.
    auto append_route(nx_ip_route const& route, std::vector<std::string>* out) -> bool {
        auto start = bytes(route.start.address);
        if (start.empty() || route.start.prefix > start.size() * 8 || (out && route.protocol)) return false;
        if (!route.end.family) {
            if (out) out->push_back(raw_l3_detail::cidr(start, route.start.prefix));
            return true;
        }
        auto end = bytes(route.end);
        if (end.size() != start.size() || std::ranges::lexicographical_compare(end, start)) return false;
        if (!out) return true;
        std::array<std::uint8_t, 16> next{}, last{};
        std::ranges::copy(start, next.begin());
        auto cursor = std::span(next).first(start.size());
        auto limit = std::span(last).first(start.size());
        auto const bits = static_cast<unsigned>(start.size() * 8);
        for (;;) {
            last = next;
            auto prefix = bits;
            while (prefix) {
                auto const i = (prefix - 1) / 8;
                auto const mask = static_cast<std::uint8_t>(1u << ((bits - prefix) % 8));
                if (next[i] & mask) break;
                last[i] |= mask;
                if (std::ranges::lexicographical_compare(end, limit)) {
                    last[i] ^= mask;
                    break;
                }
                --prefix;
            }
            out->push_back(raw_l3_detail::cidr(cursor, static_cast<std::uint8_t>(prefix)));
            if (std::ranges::equal(limit, end)) break;
            next = last;
            for (auto& b : cursor | std::views::reverse) if (++b) break;
        }
        return true;
    }

    struct Lease {
        L3Endpoint local{false, {}, false, {}, 0};
        RawIpNetworkSpec network;
        std::vector<std::string> servers, domains;

        auto assign(nx_ip_network const& state, bool system,
                    std::span<net::UdpEndpoint const> observed) -> bool {
            if (!state.revision || state.mtu < 68 || !state.address_count ||
                (state.flags & ~(NX_IP_DEFAULT_V4 | NX_IP_DEFAULT_V6 | NX_IP_DEFAULT_DNS)) ||
                !valid_array(state.addresses, state.address_count) ||
                !valid_array(state.include, state.include_count) ||
                !valid_array(state.exclude, state.exclude_count) ||
                !valid_array(state.outer_peers, state.outer_peer_count) ||
                !valid_array(state.dns_servers, state.dns_server_count) ||
                !valid_array(state.search_domains, state.search_domain_count)) return false;
            network.mtu = local.mtu = state.mtu;
            network.revision = state.revision;
            for (auto const& item : std::span(state.addresses, state.address_count)) {
                auto address = bytes(item.address);
                if (!usable_address(item.address) || item.prefix > address.size() * 8) return false;
                if (item.address.family == 4 && !local.has_v4) {
                    std::ranges::copy(address, local.local_v4.begin());
                    local.has_v4 = true;
                } else if (item.address.family == 6 && !local.has_v6) {
                    std::ranges::copy(address, local.local_v6.begin());
                    local.has_v6 = true;
                }
                if (system) network.addresses.push_back(raw_l3_detail::cidr(address, item.prefix));
            }
            network.routes.default_v4 = (state.flags & NX_IP_DEFAULT_V4) != 0;
            network.routes.default_v6 = (state.flags & NX_IP_DEFAULT_V6) != 0;
            for (auto const& r : std::span(state.include, state.include_count))
                if (!append_route(r, system ? &network.routes.include : nullptr)) return false;
            for (auto const& r : std::span(state.exclude, state.exclude_count))
                if (!append_route(r, system ? &network.routes.exclude : nullptr)) return false;
            network.outer_peers.assign(observed.begin(), observed.end());
            for (auto const& peer : std::span(state.outer_peers, state.outer_peer_count)) {
                if (!usable_address(peer.ip) || !peer.port || (peer.ip.family == 4 && peer.scope_id)) return false;
                net::UdpEndpoint ep{peer.ip.family, {}, peer.port};
                std::ranges::copy(bytes(peer.ip), ep.address.begin());
                if (!std::ranges::contains(network.outer_peers, ep)) network.outer_peers.push_back(ep);
            }
            auto copy_text = [](std::span<nx_option_text const> src, std::vector<std::string>& dst) {
                dst.reserve(src.size());
                for (auto text : src) {
                    if (!text.size || !text.data || text.size > PTRDIFF_MAX) return false;
                    auto value = std::string_view(text.data, text.size);
                    if (value.find_first_of(std::string_view("\r\n\0", 3)) != value.npos) return false;
                    dst.emplace_back(value);
                }
                return true;
            };
            return copy_text({state.dns_servers, state.dns_server_count}, servers) &&
                   copy_text({state.search_domains, state.search_domain_count}, domains);
        }
    };
}
