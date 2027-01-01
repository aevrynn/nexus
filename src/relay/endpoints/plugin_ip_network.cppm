// Convert a complete, borrowed IP lease before changing mux or device state.
module;
#include "../../../include/nexus/protocol_ip.h"
export module relay:plugin_ip_network;
import std;
import platform.ip_address;
import net.udp_socket;
import relay.l3_mux;
import :types;
import :raw_l3_host;

namespace relay::endpoints::ip_detail {
    template<class T>
    auto valid_array(T const* items, std::size_t count) noexcept -> bool {
        return !count || (items && count <= std::size_t{PTRDIFF_MAX} / sizeof(T) &&
            count <= (UINTPTR_MAX - reinterpret_cast<std::uintptr_t>(items)) / sizeof(T));
    }

    auto bytes(nx_ip_address const& ip) noexcept -> std::span<std::uint8_t const> {
        return {ip.bytes, ip.family == 4 ? 4u : ip.family == 6 ? 16u : 0u};
    }

    export [[nodiscard]] inline auto transient(std::error_code ec) noexcept -> bool {
        return ec == std::errc::operation_would_block || ec == std::errc::resource_unavailable_try_again ||
               ec == std::errc::interrupted || ec == std::errc::no_buffer_space || ec == std::errc::not_enough_memory;
    }

    export auto usable_address(std::span<std::uint8_t const> address) noexcept -> bool {
        if (address.size() == 4) return address[0] && address[0] < 224;
        return address.size() == 16 && address[0] != 255 &&
               std::ranges::any_of(address, [](auto b) { return b != 0; });
    }

    export auto local_address(MeshNetwork const& network, std::uint16_t mtu) noexcept -> L3Endpoint {
        if (network.mtu && (!mtu || network.mtu < mtu)) mtu = network.mtu;
        return {network.ipv4.has_value(), network.ipv4.value_or(std::array<std::uint8_t, 4>{}),
                network.ipv6.has_value(), network.ipv6.value_or(std::array<std::uint8_t, 16>{}), mtu};
    }

    // Reject malformed or misdirected packets before selecting a local flow.
    // A system TUN can receive traffic routed to other local interfaces.
    export auto valid_packet(std::span<std::uint8_t const> p, L3Endpoint const* local) noexcept -> bool {
        if (p.size() < 20) return false;
        auto family = p.front() >> 4;
        auto u16 = [&](std::size_t off) { return std::size_t{p[off]} * 256 + p[off + 1]; };
        if (family == 4) {
            auto h = (p[0] & 15u) * 4u;
            return h >= 20 && h <= p.size() && u16(2) == p.size() &&
                (!local || (local->has_v4 && std::ranges::equal(p.subspan(16, 4), local->local_v4)));
        }
        return family == 6 && p.size() >= 40 && u16(4) + 40 == p.size() &&
            (!local || (local->has_v6 && std::ranges::equal(p.subspan(24, 16), local->local_v6)));
    }

    export auto valid_packet(nx_ip_packet const& packet, std::uint16_t mtu,
                             L3Endpoint const* local = nullptr) noexcept -> bool {
        return packet.length && packet.length <= mtu && valid_array(packet.data, packet.length) &&
               packet.family == packet.data[0] >> 4 && valid_packet(std::span(packet.data, packet.length), local);
    }

    auto append_cidr(std::vector<std::string>& out, std::span<std::uint8_t const> address,
                     std::uint8_t prefix) -> bool {
        auto text = platform::format_ip_address(address);
        if (!text) return false;
        // Keep the address formatter's allocation, including long IPv6 text.
        text->push_back('/');
        text->append(std::to_string(prefix));
        out.push_back(std::move(*text));
        return true;
    }

    export auto assign_prefixes(nx_ip_prefix const* items, std::size_t count,
                                std::vector<std::string>& out) -> bool {
        if (!valid_array(items, count)) return false;
        out.clear();
        out.reserve(count);
        for (auto const& item : std::span(items, count)) {
            auto address = bytes(item.address);
            if (item.prefix > address.size() * 8 || !append_cidr(out, address, item.prefix)) return false;
        }
        return true;
    }

    // Decompose an inclusive range into aligned CIDRs. This also handles the
    // all-address range without overflowing a native integer at its end.
    auto append_route(nx_ip_route const& route, std::vector<std::string>* out) -> bool {
        auto start = bytes(route.start.address);
        if (start.empty() || route.start.prefix > start.size() * 8 || (out && route.protocol)) return false;
        if (!route.end.family) return !out || append_cidr(*out, start, route.start.prefix);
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
            if (!append_cidr(*out, cursor, static_cast<std::uint8_t>(prefix))) return false;
            if (std::ranges::equal(limit, end)) break;
            next = last;
            for (auto& b : cursor | std::views::reverse) if (++b) break;
        }
        return true;
    }

    export struct Lease {
        L3Endpoint local{false, {}, false, {}, 0};
        RawIpNetworkSpec network;
        std::vector<std::string> servers, domains;

        auto snapshot() const noexcept -> MeshNetwork {
            MeshNetwork result{.revision = network.revision, .mtu = network.mtu};
            if (local.has_v4) result.ipv4 = local.local_v4;
            if (local.has_v6) result.ipv6 = local.local_v6;
            return result;
        }

        auto assign(nx_ip_network const& state, bool system, std::uint16_t mtu,
                    std::span<net::UdpEndpoint const> observed = {}) -> bool {
            if (!state.revision || state.mtu < 68 || !state.address_count ||
                (state.flags & ~(NX_IP_DEFAULT_V4 | NX_IP_DEFAULT_V6 | NX_IP_DEFAULT_DNS)) ||
                !valid_array(state.addresses, state.address_count) ||
                !valid_array(state.include, state.include_count) ||
                !valid_array(state.exclude, state.exclude_count) ||
                !valid_array(state.outer_peers, state.outer_peer_count) ||
                !valid_array(state.dns_servers, state.dns_server_count) ||
                !valid_array(state.search_domains, state.search_domain_count)) return false;
            network.mtu = local.mtu = mtu ? std::min(mtu, state.mtu) : state.mtu;
            network.revision = state.revision;
            if (system) {
                network.addresses.reserve(state.address_count);
                network.routes.include.reserve(state.include_count);
                network.routes.exclude.reserve(state.exclude_count);
            }
            for (auto const& item : std::span(state.addresses, state.address_count)) {
                auto address = bytes(item.address);
                if (!usable_address(address) || item.prefix > address.size() * 8) return false;
                if (item.address.family == 4 && !local.has_v4) {
                    std::ranges::copy(address, local.local_v4.begin());
                    local.has_v4 = true;
                } else if (item.address.family == 6 && !local.has_v6) {
                    std::ranges::copy(address, local.local_v6.begin());
                    local.has_v6 = true;
                }
                if (system && !append_cidr(network.addresses, address, item.prefix)) return false;
            }
            network.routes.default_v4 = (state.flags & NX_IP_DEFAULT_V4) != 0;
            network.routes.default_v6 = (state.flags & NX_IP_DEFAULT_V6) != 0;
            for (auto const& r : std::span(state.include, state.include_count))
                if (!append_route(r, system ? &network.routes.include : nullptr)) return false;
            for (auto const& r : std::span(state.exclude, state.exclude_count))
                if (!append_route(r, system ? &network.routes.exclude : nullptr)) return false;
            if (!observed.empty()) network.outer_peers.assign(observed.begin(), observed.end());
            for (auto const& peer : std::span(state.outer_peers, state.outer_peer_count)) {
                if (!usable_address(bytes(peer.ip)) || !peer.port || (peer.ip.family == 4 && peer.scope_id)) return false;
                net::UdpEndpoint ep{peer.ip.family, {}, peer.port};
                std::ranges::copy(bytes(peer.ip), ep.address.begin());
                if (!std::ranges::contains(network.outer_peers, ep)) network.outer_peers.push_back(ep);
            }
            auto copy_text = [](std::span<nx_option_text const> src, std::vector<std::string>& dst) {
                dst.reserve(src.size());
                for (auto text : src) {
                    if (!text.size || !valid_array(text.data, text.size)) return false;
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

    // Each worker supplies its own executor context and optional extensions.
    // Resolve it directly here, without a second virtual dispatch per batch.
    export template<class Host>
    struct Callbacks {
        static auto bind(nx_ip_host_v1 table) noexcept -> nx_ip_host_v1 {
            table.version = NX_IP_HOST_ABI;
            table.size = sizeof(table);
            table.publish = [](void* ctx, std::uint64_t gen, nx_ip_network const* net) noexcept -> int {
                auto& host = Host::owner(ctx);
                if (!net || host.submitting || net->revision <= host.last_revision) return -1;
                bool withdrawing = (net->flags & NX_IP_WITHDRAWN) != 0;
                if (!host.live(gen, withdrawing)) return -1;
                if (withdrawing && (net->flags != NX_IP_WITHDRAWN || net->address_count ||
                    net->include_count || net->exclude_count || net->outer_peer_count ||
                    net->dns_server_count || net->search_domain_count)) return -1;
                try {
                    if (host.publish(*net)) return -1;
                    host.last_revision = net->revision;
                    return 0;
                } catch (...) { host.fail(); return -1; }
            };
            table.emit_ip = [](void* ctx, std::uint64_t gen, std::uint64_t revision,
                               nx_ip_packet const* packets, std::size_t count) noexcept -> int {
                auto& host = Host::owner(ctx);
                if (!host.live(gen) || !revision || revision != host.revision) return 0;
                if (host.submitting || count > std::size_t{std::numeric_limits<int>::max()} ||
                    !valid_array(packets, count)) return -1;
                try { return host.receive({packets, count}); } catch (...) { host.fail(); return -1; }
            };
            table.wake = [](void* ctx, std::uint64_t gen) noexcept {
                auto& host = Host::owner(ctx);
                if (host.live(gen)) host.notify();
            };
            table.fail = [](void* ctx, std::uint64_t gen) noexcept {
                auto& host = Host::owner(ctx);
                if (host.live(gen)) host.fail();
            };
            return table;
        }
    };
}
