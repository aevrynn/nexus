// Validate a candidate without opening sockets or attaching devices.
module config;
import std;
import config.kdl_common;
import containers.flat_hash_set;

namespace config {
    namespace {
        using Address = std::array<std::uint8_t, 16>;
        struct Socket {
            std::string_view netns;
            std::uint16_t port;
            bool ipv6;
            Address address;
            unsigned protocols;
            auto operator<=>(Socket const&) const = default;
        };

        auto address(InboundConfig const& entry) noexcept -> Address {
            if (entry.listen_address) return *entry.listen_address;
            if (entry.quic_app) return entry.quic_app->listen_address;
            if (entry.http3_datagrams) return entry.http3_datagrams->listen_address;
            if (entry.redirect_address) return *entry.redirect_address;
            if (entry.fixed_udp) return entry.fixed_udp->listen_address;
            if (entry.http && entry.http->has_tls) return entry.http->listen_address;
            Address loopback{};
            if (entry.listen_ipv6) loopback[15] = 1;
            else { loopback[0] = 127; loopback[3] = 1; }
            return loopback;
        }

        auto transports(InboundConfig const& entry, bool native_udp) noexcept -> unsigned {
            constexpr unsigned tcp = 1, udp = 2;
            if (entry.transparent_udp) return tcp | udp;
            if (entry.native_listener()) return native_udp ? tcp | udp : tcp;
            if (entry.type == Inbound::http && entry.http && entry.http->has_tls && entry.http->http3)
                return entry.http->http2 ? tcp | udp : udp;
            if (entry.admission && entry.admission->http_channel &&
                entry.admission->http_channel->endpoint.version == http::channel::HttpVersion::http3) return udp;
            if (entry.type == Inbound::quic_app || entry.type == Inbound::http3_datagrams || entry.type == Inbound::fixed_udp)
                return udp;
            return tcp;
        }

        auto overlaps(std::span<Socket> sockets) -> bool {
            // Sorted by namespace, port, family and address. The wildcard
            // sorts first, so keep its transports for the entire port group.
            std::ranges::sort(sockets);
            Socket const* previous = nullptr;
            unsigned wildcard = 0, same = 0;
            for (auto const& current : sockets) {
                if (!previous || previous->port != current.port || previous->ipv6 != current.ipv6 ||
                    previous->netns != current.netns) wildcard = same = 0;
                else if (previous->address != current.address) same = 0;
                if ((wildcard | same) & current.protocols) return true;
                same |= current.protocols;
                if (current.address == Address{}) wildcard = same;
                previous = &current;
            }
            return false;
        }
    }

    [[gnu::cold, gnu::noinline]]
    auto validate_listeners(Config const& cfg, bool native_udp) -> std::expected<void, std::string> {
        constexpr auto conflict = "inbound listen endpoints overlap";
        containers::FlatHashSet<std::string_view> interfaces, paths;
        std::vector<int> descriptors;
        std::vector<Socket> sockets;
        bool multiple = cfg.inbounds.size() > 1;
        if (multiple) sockets.reserve(cfg.inbounds.size());
        for (auto const& entry : cfg.inbounds) {
            if (entry.tun) {
                auto const& tun = *entry.tun;
                if (!tun.interface_name.empty() && !interfaces.insert(tun.interface_name).second)
                    return kdl::error(conflict);
                if (multiple && tun.device_fd) descriptors.push_back(tun.device_fd->number);
            } else if (multiple && !entry.unix_path.empty()) {
                if (!paths.insert(entry.unix_path).second) return kdl::error(conflict);
            } else if (multiple) {
                sockets.push_back({entry.listen.netns, entry.port, entry.listen_ipv6,
                                   address(entry), transports(entry, native_udp)});
            }
        }
        if (descriptors.size() > 1) {
            std::ranges::sort(descriptors);
            if (std::ranges::adjacent_find(descriptors) != descriptors.end()) return kdl::error(conflict);
        }
        if (sockets.size() > 1 && overlaps(sockets)) return kdl::error(conflict);
        for (auto const& ep : cfg.endpoints) {
            if (!ep.is_system() || ep.l3().interface_name.empty()) continue;
            if (!interfaces.insert(ep.l3().interface_name).second)
                return kdl::error("duplicate system TUN interface-name: ", ep.l3().interface_name);
        }
        return {};
    }
}
