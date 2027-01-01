export module plugin.tailscale.wireguard_routes;
import std;
import plugin.tailscale.services;
import plugin.tailscale.derp;
import plugin.tailscale.control_messages;
import plugin.tailscale.control;
import plugin.tailscale.map_session;
import plugin.tailscale.snapshot;

export namespace tailscale::wireguard_routes {
    using Wall = std::chrono::system_clock;
    namespace cm = control_messages;

    enum class Error { unauthorized, conflict, limit, address, exit_node_not_found };
    struct PeerSettings {
        Key peer_public{};
        std::optional<SocketAddress> peer;
        std::uint16_t mtu{};
        bool relay_only{};
        std::vector<Cidr> allowed_ips;
    };
    struct Peer {
        std::int64_t id = 0;
        PeerSettings settings;
        std::optional<std::chrono::sys_seconds> not_after;
        bool managed_path = false;
        bool is_exit_node = false;
        bool derp_path = false;
        // Explicit userspace exits can authorize /0 without owning that
        // prefix in the global routing table.
        bool exit_ipv4 = false, exit_ipv6 = false;
        [[nodiscard]] auto permits_exit(std::uint8_t family) const noexcept -> bool {
            return family == 4 ? exit_ipv4 : family == 6 && exit_ipv6;
        }
    };
    struct RouteNetwork {
        std::uint16_t mtu = 1280;
        std::vector<Cidr> addresses;
        std::vector<Cidr> routes;
        auto operator==(RouteNetwork const&) const -> bool = default;
    };
    struct Policy {
        bool accept_routes = false;
        std::optional<control::NodePublic> exit_node;
        std::string_view exit_node_name;
        std::optional<Cidr> exit_node_ip;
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
        std::vector<SocketAddress> bypass_endpoints;
        std::vector<SocketAddress> optional_bypass_endpoints;
        std::vector<cm::Prefix> lan_bypass_routes;
    };

    inline auto usable(snapshot::Peer const& peer, Wall::time_point now) noexcept -> bool {

        return ::tailscale::wire::peer_usable(peer.machine_authorized,peer.expired,peer.not_after.has_value(),
            peer.not_after ? peer.not_after->time_since_epoch().count() : 0,
            std::chrono::floor<std::chrono::seconds>(now).time_since_epoch().count());
    }

    namespace detail {
        inline constexpr auto ip_bytes(std::uint8_t family) noexcept -> std::size_t {
            return family == 6 ? 16u : family == 4 ? 4u : 0u;
        }
        inline auto expires_with(Plan& plan, std::optional<std::chrono::sys_seconds> expiry) noexcept -> void {
            if (expiry && (!plan.expires || *expiry < *plan.expires)) plan.expires = expiry;
        }
        inline auto resolve_exit(std::span<snapshot::Peer const> peers, std::string_view name, Wall::time_point now,
                                 control::NodePublic const* key=nullptr, Cidr const* address=nullptr)
            noexcept -> std::int64_t {

            if ((!key && !address && name.empty())) return 0;
            auto ip=ParseScope::parse_ip(name);
            ExitSelector selector{.key=key ? key->view().data() : nullptr,.name=name.data(),.name_len=name.size()};
            if (ip) {
                selector.address=ip->bytes.data();
                selector.family=ip->size==4 ? 4 : 6;
                selector.name_len=0;
            } else if (address) {
                selector.address=address->address.data();
                selector.family=address->family;
            }
            std::int64_t id=0;
            for (auto const& peer:peers) {
                bool match=selector.address && std::ranges::any_of(peer.addresses,[&](auto const& a) {
                    return a.family==selector.family && a.bits==ip_bytes(a.family)*8u &&
                        std::ranges::equal(a.address,std::span<std::uint8_t const>(selector.address,16));
                });
                ExitCandidate candidate{peer.id,peer.key.view().data(),peer.dns_name.data(),peer.dns_name.size(),
                    usable(peer,now),peer.offers_exit_node(),match};
                if (::tailscale::wire::select_exit(&selector,&candidate,&id)) return 0;
            }
            return id;
        }
        inline auto selector(std::string_view name,IpAddress& storage) -> ExitSelector {
            if (auto ip=ParseScope::parse_ip(name)) {
                storage=*ip;
                return {.address=storage.bytes.data(),.family=static_cast<std::uint8_t>(ip->size==4 ? 4 : 6)};
            }
            return {.name=name.data(),.name_len=name.size()};
        }
        inline auto cidr(RoutePrefix const& p) -> Cidr {
            return {p.family,std::to_array(p.address),p.bits};
        }
    }

    struct DiscoveryLookup {
        void* context;
        std::optional<SocketAddress> (*lookup)(void*,control::NodePublic const&);
        auto operator()(this DiscoveryLookup const& self, control::NodePublic const& peer) -> std::optional<SocketAddress> {
            return self.lookup(self.context,peer);
        }
    };
    struct EndpointReachable {
        void* context;
        bool (*reachable)(void*,SocketAddress const&);
        auto operator()(this EndpointReachable const& self, SocketAddress const& ep) -> bool {
            return self.reachable(self.context,ep);
        }
    };

    [[nodiscard]] inline auto plan(map_session::State const& state, Policy const& policy, std::uint16_t mtu,
                                   std::span<const SocketAddress> protected_endpoints, Wall::time_point now,
                                   std::uint16_t relay_region = 0,
                                   std::optional<DiscoveryLookup> discovery = std::nullopt,
                                   std::span<const SocketAddress> optional_protected_endpoints = {},
                                   std::optional<EndpointReachable> endpoint_reachable = std::nullopt,
                                   std::optional<DiscoveryLookup> peer_relay = std::nullopt)
        -> std::expected<Plan, Error> {
        auto self = state.self();
        if (!self || !usable(*self, now)) return std::unexpected(Error::unauthorized);

        Plan result;
        result.network.mtu=mtu;
        result.expires=self->not_after;
        result.bypass_endpoints.assign(protected_endpoints.begin(),protected_endpoints.end());
        result.optional_bypass_endpoints.assign(optional_protected_endpoints.begin(),optional_protected_endpoints.end());
        auto peers=state.peers();
        std::size_t total=self->addresses.size()+policy.advertise_routes.size()+protected_endpoints.size()+
            optional_protected_endpoints.size()+(peer_relay ? peers.size() : 0),allowed=0;
        for (auto const& peer:peers) {
            total+=peer.addresses.size()+peer.endpoints.size();
            allowed+=peer.allowed_ips.size();
        }
        // All spans below borrow the same reserved arena until plan_routes returns.
        std::vector<RoutePrefix> prefixes;
        prefixes.reserve(total+allowed);
        std::vector<std::uint8_t> actions(allowed);
        std::vector<RoutePeer> inputs;
        std::vector<std::optional<SocketAddress>> paths;
        inputs.reserve(peers.size());
        paths.reserve(peers.size());
        auto append=[&](auto const& list) -> RoutePrefix const* {
            if (list.empty()) return nullptr;
            auto begin=prefixes.size();
            for (auto const& a:list) prefixes.push_back(std::bit_cast<RoutePrefix>(a));
            return prefixes.data()+begin;
        };
        auto local=append(self->addresses);
        auto advertised=append(policy.advertise_routes);
        std::size_t offset=0;
        for (auto const& remote:peers) {
            if (!usable(remote,now)) continue;
            for (auto const& ep:remote.endpoints)
                result.optional_bypass_endpoints.push_back({ep.family,ep.address,ep.port});
            auto& direct=paths.emplace_back();
            if (!policy.force_relay_only) {
                if (discovery) direct=(*discovery)(remote.key);
                else for (auto const& ep:remote.endpoints) {
                    SocketAddress candidate{ep.family,ep.address,ep.port};
                    if (!endpoint_reachable || (*endpoint_reachable)(candidate)) { direct=candidate; break; }
                }
            }
            auto relay=!direct && peer_relay ? (*peer_relay)(remote.key) : std::nullopt;
            if (relay) result.optional_bypass_endpoints.push_back(*relay);
            inputs.push_back({{remote.id,remote.key.view().data(),remote.dns_name.data(),remote.dns_name.size(),1,0,0},
                remote.home_derp,append(remote.addresses),append(remote.allowed_ips),remote.addresses.size(),
                remote.allowed_ips.size(),direct.has_value(),0,remote.allowed_ips.empty() ? nullptr : actions.data()+offset,
                relay.has_value()});
            offset+=remote.allowed_ips.size();
        }
        auto first_outer=prefixes.size();
        for (auto const* outer:{&result.bypass_endpoints,&result.optional_bypass_endpoints})
            for (auto const& ep:*outer) {
                RoutePrefix a{.family=ep.family};
                std::ranges::copy(ep.address,a.address);
                prefixes.push_back(a);
            }
        std::vector<IpAddress> storage(policy.exit_nodes.size()+1);
        auto primary=detail::selector(policy.exit_node_name,storage.back());
        if (policy.exit_node) primary.key=policy.exit_node->view().data();
        if (policy.exit_node_ip && !primary.address) {
            primary.address=policy.exit_node_ip->address.data();
            primary.family=policy.exit_node_ip->family;
        }
        std::vector<ExitSelector> views;
        views.reserve(policy.exit_nodes.size());
        for (auto const& name:policy.exit_nodes) views.push_back(detail::selector(name,storage[views.size()]));
        result.exit_peers.resize(views.size());
        bool wants=primary.key || primary.address || primary.name_len;
        RouteNetworkInput network{local,prefixes.size()==first_outer ? nullptr : prefixes.data()+first_outer,
            advertised,self->addresses.size(),prefixes.size()-first_outer,protected_endpoints.size(),policy.advertise_routes.size(),
            wants ? &primary : nullptr,views.data(),views.size(),mtu,relay_region,policy.accept_routes,
            policy.force_relay_only,policy.exit_node_allow_lan_access};
        std::vector<RoutePrefix> routes(allowed+2);
        RouteOutput out{.tun=routes.data(),.capacity=routes.size(),.views=result.exit_peers.data()};
        switch (::tailscale::wire::plan_routes(&network,inputs.data(),inputs.size(),&out)) {
        case 0: break;
        case wire_conflict: return std::unexpected(Error::conflict);
        case wire_no_exit: return std::unexpected(Error::exit_node_not_found);
        case wire_capacity: return std::unexpected(Error::limit);
        default: return std::unexpected(Error::address);
        }
        if (out.count>routes.size() || out.lan_count>std::size(out.lan)) return std::unexpected(Error::limit);
        if (out.selected) result.exit_node_peer_id=out.selected;
        result.advertised_routes.assign(policy.advertise_routes.begin(),policy.advertise_routes.end());
        for (auto const& a:self->addresses) result.network.addresses.push_back({a.family,a.address,a.bits});
        result.network.routes.reserve(out.count);
        for (std::size_t i=0;i<out.count;++i) result.network.routes.push_back(detail::cidr(routes[i]));
        for (std::size_t i=0;i<out.lan_count;++i) result.lan_bypass_routes.push_back(std::bit_cast<cm::Prefix>(out.lan[i]));
        std::size_t cursor=0;
        for (auto const& remote:peers) {
            if (cursor==inputs.size() || inputs[cursor].peer.id!=remote.id) continue;
            auto const& input=inputs[cursor];
            auto const& direct=paths[cursor++];
            if (!input.path) continue;
            Peer peer{.id=remote.id,.settings={.peer=direct,.mtu=mtu,.relay_only=input.path==wire_path_relay},
                .not_after=remote.not_after,.managed_path=bool(discovery),.is_exit_node=remote.id==out.selected,
                .derp_path=relay_region && remote.home_derp==relay_region};
            std::ranges::copy(remote.key.view(),peer.settings.peer_public.begin());
            for (std::size_t i=0;i<remote.allowed_ips.size();++i) {
                if (!input.actions[i]) continue;
                auto const& a=remote.allowed_ips[i];
                peer.settings.allowed_ips.push_back({a.family,a.address,a.bits});
                if (input.actions[i]&wire_route_explicit) (a.family==4 ? peer.exit_ipv4 : peer.exit_ipv6)=true;
            }
            if (!peer.settings.allowed_ips.empty()) {
                detail::expires_with(result,peer.not_after);
                result.peers.push_back(std::move(peer));
            }
        }
        return result;
    }

    [[nodiscard]] inline auto plan(map_session::State const& state, bool accept_routes, std::uint16_t mtu,
                                   std::span<const SocketAddress> protected_endpoints, Wall::time_point now,
                                   std::uint16_t relay_region = 0,
                                   std::optional<DiscoveryLookup> discovery = std::nullopt)
        -> std::expected<Plan, Error> {
        return plan(state, Policy{.accept_routes = accept_routes}, mtu, protected_endpoints, now, relay_region, discovery);
    }
}
