export module tailscale.wireguard_routes;
import std;
import functional;
import tailscale.control_messages;
import tailscale.control;
import tailscale.map_session;
import tailscale.snapshot;
import net.udp_socket;
import packet.tun_network_plan;
import packet.endpoint_tun;
import platform.ip_address;
import wireguard.endpoint;

export namespace tailscale::wireguard_routes {
    using Wall = std::chrono::system_clock;
    namespace cm = control_messages;

    enum class Error { unauthorized, conflict, limit, address, exit_node_not_found };
    struct Peer {
        std::int64_t id = 0;
        wireguard::EndpointConfig settings;
        std::optional<std::chrono::sys_seconds> not_after;
        bool managed_path = false;
        bool is_exit_node = false;
        // Explicit userspace exits can authorize /0 without owning that
        // prefix in the global routing table.
        bool exit_ipv4 = false, exit_ipv6 = false;
        [[nodiscard]] auto permits_exit(std::uint8_t family) const noexcept -> bool {
            return family == 4 ? exit_ipv4 : family == 6 && exit_ipv6;
        }
    };
    struct RouteNetwork {
        std::uint16_t mtu = 1280;
        std::vector<packet::TunCidr> addresses;
        std::vector<packet::TunCidr> routes;
        auto operator==(RouteNetwork const&) const -> bool = default;
    };
    struct Policy {
        bool accept_routes = false;
        std::optional<control::NodePublic> exit_node;
        std::string_view exit_node_name;
        std::optional<packet::TunCidr> exit_node_ip;
        bool exit_node_allow_lan_access = true;
        bool force_relay_only = false;
        std::span<cm::Prefix const> advertise_routes{};
        std::span<std::string const> exit_nodes{};
    };
    struct Plan {
        RouteNetwork network;
        std::vector<Peer> peers;
        std::optional<std::chrono::sys_seconds> expires;
        std::optional<std::int64_t> exit_node_peer_id;
        // Indexed by Policy::exit_nodes. Zero denotes an unavailable selector.
        std::vector<std::int64_t> exit_peers;
        std::vector<cm::Prefix> advertised_routes;
        std::vector<net::UdpEndpoint> bypass_endpoints;
        std::vector<net::UdpEndpoint> optional_bypass_endpoints;
        std::vector<cm::Prefix> lan_bypass_routes;
    };

    inline auto usable(snapshot::Peer const& peer, Wall::time_point now) noexcept -> bool {
        return peer.machine_authorized && !peer.expired &&
            (!peer.not_after || now < *peer.not_after);
    }

    namespace detail {
        inline constexpr auto ip_bytes(std::uint8_t family) noexcept -> std::size_t {
            return family == 6 ? 16u : family == 4 ? 4u : 0u;
        }
        inline auto valid_cidr(packet::TunCidr const& c, bool mask) noexcept -> bool {
            std::size_t const width = ip_bytes(c.family);
            if (!width || !c.prefix || c.prefix > width * 8u) return false;
            for (std::size_t i = width; i < c.address.size(); ++i) if (c.address[i] != 0) return false;
            if (!mask) return true;
            return c == packet::mask_tun_cidr(c);
        }
        inline auto format_cidr(packet::TunCidr const& c) -> std::string {
            auto ip = platform::format_ip_address(std::span(c.address).first(ip_bytes(c.family)));
            return ip ? *ip + "/" + std::to_string(c.prefix) : std::string{};
        }
        inline auto format_prefix(cm::Prefix const& p) -> std::string {
            return format_cidr({p.family, p.address, p.bits});
        }
        inline auto prefix(cm::Prefix const& remote) noexcept -> packet::TunCidr {
            return {remote.family, remote.address, remote.bits};
        }
        inline auto host(packet::TunCidr const& address) noexcept -> bool {
            return address.prefix == ip_bytes(address.family) * 8u && valid_cidr(address, false);
        }
        inline auto is_default_route(cm::Prefix const& route) noexcept -> bool {
            return (route.family == 4 || route.family == 6) && route.bits == 0 &&
                std::ranges::all_of(route.address, [](auto b) { return b == 0; });
        }
        inline auto covers(packet::TunCidr const& route, net::UdpEndpoint const& endpoint) noexcept -> bool {
            return packet::tun_cidr_covers(route, {endpoint.family, endpoint.address,
                static_cast<std::uint8_t>(ip_bytes(endpoint.family) * 8u)});
        }
        inline auto expires_with(Plan& plan, std::optional<std::chrono::sys_seconds> expiry) noexcept -> void {
            if (expiry && (!plan.expires || *expiry < *plan.expires)) plan.expires = expiry;
        }
        inline auto matches_exit_name(snapshot::Peer const& remote, std::string_view want) noexcept -> bool {
            if (!want.empty() && !remote.dns_name.empty()) {
                while (!want.empty() && want.back() == '.') want.remove_suffix(1);
                auto eq_icase = [](std::string_view a, std::string_view b) noexcept {
                    if (a.size() != b.size()) return false;
                    for (std::size_t i = 0; i < a.size(); ++i) {
                        auto ca = static_cast<unsigned char>(a[i]), cb = static_cast<unsigned char>(b[i]);
                        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
                        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
                        if (ca != cb) return false;
                    }
                    return true;
                };
                if (eq_icase(remote.dns_name, want)) return true;
                auto dot = remote.dns_name.find('.');
                if (dot != std::string::npos && eq_icase(std::string_view(remote.dns_name).substr(0, dot), want)) return true;
            }
            return false;
        }
        inline auto matches_exit_ip(snapshot::Peer const& remote, std::uint8_t family,
                                    std::array<std::uint8_t,16> const& address) noexcept -> bool {
            return std::ranges::any_of(remote.addresses, [&](auto const& addr) {
                return addr.family == family && addr.address == address && host(prefix(addr));
            });
        }
        inline auto matches_exit_node(snapshot::Peer const& remote, Policy const& policy) noexcept -> bool {
            if (policy.exit_node) return remote.key == *policy.exit_node;
            if (policy.exit_node_ip && matches_exit_ip(remote, policy.exit_node_ip->family, policy.exit_node_ip->address))
                return true;
            if (auto ip = platform::parse_ip_address(policy.exit_node_name))
                return matches_exit_ip(remote, ip->size == 4 ? 4 : 6, ip->bytes);
            return matches_exit_name(remote, policy.exit_node_name);
        }
        inline auto resolve_exit(std::span<snapshot::Peer const> peers, std::string_view name, Wall::time_point now)
            noexcept -> std::int64_t {
            if (name.empty()) return 0;
            auto ip = platform::parse_ip_address(name);
            std::int64_t id = 0;
            for (auto const& remote : peers) {
                if (!usable(remote, now) || !remote.offers_exit_node()) continue;
                bool match = ip ? matches_exit_ip(remote, ip->size == 4 ? 4 : 6, ip->bytes) : matches_exit_name(remote, name);
                if (!match) continue;
                // Ambiguous short names must not change identity as paths come and go.
                if (id) return 0;
                id = remote.id;
            }
            return id;
        }
        inline auto push_tun_route(Plan& plan, packet::TunCidr const& route) -> std::expected<void, Error> {
            if (std::ranges::contains(plan.network.routes, route)) return std::unexpected(Error::conflict);
            if (plan.network.routes.size() >= 64) return std::unexpected(Error::limit);
            plan.network.routes.push_back(route);
            return {};
        }
        inline auto add_route(Plan& plan, Peer& peer, packet::TunCidr const& route,
                              std::span<const net::UdpEndpoint> protected_endpoints) -> std::expected<void, Error> {
            if (std::ranges::none_of(plan.network.addresses, [&](auto const& local) { return local.family == route.family; })) return {};
            if (std::ranges::any_of(plan.network.addresses, [&](auto const& local) { return packet::tun_cidr_covers(route, local); }) ||
                std::ranges::any_of(protected_endpoints, [&](auto const& remote) { return covers(route, remote); }))
                return std::unexpected(Error::conflict);
            if (auto pushed = push_tun_route(plan, route); !pushed) return pushed;
            peer.settings.allowed_ips.push_back({route.family, route.address, route.prefix});
            return {};
        }
        inline auto add_exit_default_route(Plan& plan, Peer& peer, std::uint8_t family) -> std::expected<bool, Error> {
            if (std::ranges::none_of(plan.network.addresses, [&](auto const& local) { return local.family == family; })) return false;
            packet::TunCidr lo{family, {}, 1}, hi{family, {}, 1};
            hi.address[0] = 0x80;
            if (auto a = push_tun_route(plan, lo); !a) return std::unexpected(a.error());
            if (auto b = push_tun_route(plan, hi); !b) return std::unexpected(b.error());
            peer.settings.allowed_ips.push_back({family, {}, 0});
            return true;
        }
        inline auto append_lan_bypass_routes(Plan& plan) -> void {
            bool has_v4 = std::ranges::any_of(plan.network.addresses, [](auto const& a) { return a.family == 4; });
            bool has_v6 = std::ranges::any_of(plan.network.addresses, [](auto const& a) { return a.family == 6; });
            if (has_v4) {
                plan.lan_bypass_routes.push_back({{10, 0, 0, 0}, 4, 8});
                plan.lan_bypass_routes.push_back({{172, 16, 0, 0}, 4, 12});
                plan.lan_bypass_routes.push_back({{192, 168, 0, 0}, 4, 16});
                plan.lan_bypass_routes.push_back({{169, 254, 0, 0}, 4, 16});
            }
            if (has_v6) {
                plan.lan_bypass_routes.push_back({{0xfc, 0x00}, 6, 7});
                plan.lan_bypass_routes.push_back({{0xfe, 0x80}, 6, 10});
            }
        }
    }

    inline auto to_endpoint_tun_config(std::string_view iface, Plan const& plan) -> packet::EndpointTunConfig {
        packet::EndpointTunConfig cfg{.interface_name = std::string(iface), .mtu = plan.network.mtu, .auto_route = false};
        for (auto const& a : plan.network.addresses)
            if (auto s = detail::format_cidr(a); !s.empty()) cfg.addresses.push_back(std::move(s));
        for (auto const& r : plan.network.routes)
            if (auto s = detail::format_cidr(r); !s.empty()) cfg.include_routes.push_back(std::move(s));
        for (auto const& ep : plan.bypass_endpoints) {
            if (auto w = detail::ip_bytes(ep.family); w != 0)
                if (auto s = detail::format_cidr({ep.family, ep.address, static_cast<std::uint8_t>(w * 8u)}); !s.empty())
                    cfg.exclude_routes.push_back(std::move(s));
        }
        for (auto const& ep : plan.optional_bypass_endpoints) {
            if (auto w = detail::ip_bytes(ep.family); w != 0)
                if (auto s = detail::format_cidr({ep.family, ep.address, static_cast<std::uint8_t>(w * 8u)}); !s.empty())
                    cfg.optional_exclude_routes.push_back(std::move(s));
        }
        for (auto const& lb : plan.lan_bypass_routes)
            if (auto s = detail::format_prefix(lb); !s.empty()) cfg.lan_bypass_routes.push_back(std::move(s));
        return cfg;
    }

    using DiscoveryLookup = functional::function_ref<std::optional<net::UdpEndpoint>(control::NodePublic const&) const>;
    using EndpointReachable = functional::function_ref<bool(net::UdpEndpoint const&) const>;

    [[nodiscard]] inline auto plan(map_session::State const& state, Policy const& policy, std::uint16_t mtu,
                                   std::span<const net::UdpEndpoint> protected_endpoints, Wall::time_point now,
                                   std::uint16_t relay_region = 0,
                                   std::optional<DiscoveryLookup> discovery = std::nullopt,
                                   std::span<const net::UdpEndpoint> optional_protected_endpoints = {},
                                   std::optional<EndpointReachable> endpoint_reachable = std::nullopt)
        -> std::expected<Plan, Error> {
        auto self = state.self();
        if (!self || !usable(*self, now)) return std::unexpected(Error::unauthorized);
        if (mtu < 68 || mtu > 65535) return std::unexpected(Error::address);
        Plan result;
        result.network.mtu = mtu;
        detail::expires_with(result, self->not_after);
        for (auto const& address : self->addresses) {
            auto local = detail::prefix(address);
            if (!detail::host(local) || result.network.addresses.size() >= 16 ||
                std::ranges::any_of(protected_endpoints, [&](auto const& remote) { return detail::covers(local, remote); }))
                return std::unexpected(Error::address);
            result.network.addresses.push_back(local);
        }
        if (result.network.addresses.empty()) return std::unexpected(Error::address);
        if (std::ranges::any_of(result.network.addresses, [](auto const& a) { return a.family == 6; }) && mtu < 1280)
            return std::unexpected(Error::address);
        for (auto const& adv : policy.advertise_routes) {
            if (detail::is_default_route(adv)) { result.advertised_routes.push_back(adv); continue; }
            auto route = detail::prefix(adv);
            if (!detail::valid_cidr(route, true)) return std::unexpected(Error::address);
            result.advertised_routes.push_back(adv);
        }
        std::vector<net::UdpEndpoint> outer(protected_endpoints.begin(), protected_endpoints.end());
        result.bypass_endpoints = outer;
        for (auto const& ep : optional_protected_endpoints) {
            outer.push_back(ep);
            result.optional_bypass_endpoints.push_back(ep);
            if (std::ranges::any_of(result.network.addresses, [&](auto const& entry) { return detail::covers(entry, ep); }))
                return std::unexpected(Error::conflict);
        }
        for (auto const& remote : state.peers()) {
            if (!usable(remote, now)) continue;
            for (auto const& address : remote.endpoints) {
                auto candidate = net::UdpEndpoint{address.family, address.address, address.port};
                outer.push_back(candidate);
                result.optional_bypass_endpoints.push_back(candidate);
                if (std::ranges::any_of(result.network.addresses, [&](auto const& entry) { return detail::covers(entry, candidate); }))
                    return std::unexpected(Error::conflict);
            }
        }
        bool wants_exit = policy.exit_node.has_value() || !policy.exit_node_name.empty() || policy.exit_node_ip.has_value();
        result.exit_peers.reserve(policy.exit_nodes.size());
        for (auto const& name : policy.exit_nodes)
            result.exit_peers.push_back(detail::resolve_exit(state.peers(), name, now));
        for (auto const& remote : state.peers()) {
            if (!usable(remote, now)) continue;
            std::optional<net::UdpEndpoint> direct;
            if (!policy.force_relay_only) {
                if (discovery) direct = (*discovery)(remote.key);
                else if (!remote.endpoints.empty()) {
                    for (auto const& endpoint : remote.endpoints) {
                        net::UdpEndpoint candidate{endpoint.family, endpoint.address, endpoint.port};
                        if (!endpoint_reachable || (*endpoint_reachable)(candidate)) {
                            direct = candidate;
                            break;
                        }
                    }
                }
            }
            bool relay = !direct && relay_region && remote.home_derp == relay_region;
            if (!relay && !direct) continue;
            bool selected_exit = wants_exit && detail::matches_exit_node(remote, policy) && remote.offers_exit_node();
            bool named_exit = std::ranges::contains(result.exit_peers, remote.id);
            Peer peer{.id = remote.id, .settings = {.peer = direct, .mtu = mtu, .relay_only = relay},
                      .not_after = remote.not_after, .managed_path = bool(discovery)};
            std::ranges::copy(remote.key.view(), peer.settings.peer_public.begin());
            bool exit_routes_added = false;
            for (auto const& address : remote.allowed_ips) {
                if (detail::is_default_route(address)) {
                    if (selected_exit) {
                        auto added = detail::add_exit_default_route(result, peer, address.family);
                        if (!added) return std::unexpected(added.error());
                        if (!*added) continue;
                        exit_routes_added = true;
                    } else if (named_exit) {
                        if (std::ranges::none_of(result.network.addresses,
                            [&](auto const& local) { return local.family == address.family; })) continue;
                        peer.settings.allowed_ips.push_back({address.family, {}, 0});
                    }
                    if (named_exit) {
                        if (address.family == 4) peer.exit_ipv4 = true;
                        else peer.exit_ipv6 = true;
                    }
                    continue;
                }
                auto route = detail::prefix(address);
                if (!detail::valid_cidr(route, true)) return std::unexpected(Error::address);
                bool peer_address = detail::host(route) && std::ranges::find(remote.addresses, address) != remote.addresses.end();
                if (!peer_address && !policy.accept_routes) continue;
                auto added = detail::add_route(result, peer, route, outer);
                if (!added) return std::unexpected(added.error());
            }
            if (selected_exit && exit_routes_added) {
                peer.is_exit_node = true;
                result.exit_node_peer_id = remote.id;
            }
            if (policy.exit_node_allow_lan_access && result.lan_bypass_routes.empty() &&
                (peer.is_exit_node || peer.exit_ipv4 || peer.exit_ipv6)) detail::append_lan_bypass_routes(result);
            if (!peer.settings.allowed_ips.empty()) {
                detail::expires_with(result, peer.not_after);
                result.peers.push_back(std::move(peer));
            }
        }
        if (wants_exit && !result.exit_node_peer_id) return std::unexpected(Error::exit_node_not_found);
        for (auto& id : result.exit_peers) {
            if (id && std::ranges::none_of(result.peers, [&](auto const& peer) {
                    return peer.id == id && (peer.exit_ipv4 || peer.exit_ipv6);
                })) id = 0;
        }
        return result;
    }

    [[nodiscard]] inline auto plan(map_session::State const& state, bool accept_routes, std::uint16_t mtu,
                                   std::span<const net::UdpEndpoint> protected_endpoints, Wall::time_point now,
                                   std::uint16_t relay_region = 0,
                                   std::optional<DiscoveryLookup> discovery = std::nullopt)
        -> std::expected<Plan, Error> {
        return plan(state, Policy{.accept_routes = accept_routes}, mtu, protected_endpoints, now, relay_region, discovery);
    }
}
