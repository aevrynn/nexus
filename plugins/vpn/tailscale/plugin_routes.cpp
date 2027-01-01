module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
module plugin.tailscale.device;
import std;
import plugin.tailscale.control;
import plugin.tailscale.control_messages;
import plugin.tailscale.derp;
import plugin.tailscale.discovery;
import plugin.tailscale.map_session;
import plugin.tailscale.replies;
import plugin.tailscale.services;
import plugin.tailscale.snapshot;
import plugin.tailscale.wireguard_routes;

namespace tailscale {
    namespace {
        auto prefix(Cidr const& cidr) noexcept -> nx_ip_prefix {
            nx_ip_prefix result{.address={.family=cidr.family},.prefix=cidr.prefix};
            std::ranges::copy(cidr.address,result.address.bytes);
            return result;
        }
        auto host_route(SocketAddress const& ep) noexcept -> nx_ip_prefix {
            return {to_socket(ep).ip,static_cast<std::uint8_t>(ep.family==4 ? 32 : 128)};
        }
        auto address_of(std::optional<SocketAddress> const& ep,nx_socket_address& scratch) noexcept
            -> nx_socket_address const* {
            if (!ep) return nullptr;
            scratch=to_socket(*ep);
            return &scratch;
        }
        auto binding(wireguard_routes::Peer const& peer) noexcept -> RouteBinding {
            static_assert(sizeof(Cidr)==18 && std::has_unique_object_representations_v<Cidr>);
            auto const& settings=peer.settings;
            auto const& direct=settings.peer;
            return {{peer.id,settings.peer_public.data()},
                    reinterpret_cast<std::uint8_t const*>(settings.allowed_ips.data()),settings.allowed_ips.size(),
                    direct ? direct->address.data() : nullptr,
                    direct ? direct->port : std::uint16_t{},direct ? direct->family : std::uint8_t{},
                    peer.managed_path,peer.is_exit_node,peer.exit_ipv4,peer.exit_ipv6};
        }
    }

    auto Device::attach(wireguard_routes::Plan const& plan,bool changed) -> bool {
        auto const& network=plan.network;
        if (!(host_.flags&NX_IP_SYSTEM)) {
            std::array<unsigned,2> counts{};
            for (auto const& a:network.addresses) if (++counts[a.family==6]>1) return false;
            if (!changed && network_==network) return true;
        }
        std::vector<nx_ip_prefix> addresses,optional,lan;
        std::vector<nx_ip_route> include,exclude;
        addresses.reserve(network.addresses.size());
        for (auto const& a:network.addresses) addresses.push_back(prefix(a));
        include.reserve(network.routes.size());
        for (auto const& a:network.routes) include.push_back({prefix(a)});
        exclude.reserve(plan.bypass_endpoints.size());
        for (auto const& ep:plan.bypass_endpoints) exclude.push_back({host_route(ep)});
        if (host_.flags&NX_IP_SYSTEM) {
            optional.reserve(plan.optional_bypass_endpoints.size());
            for (auto const& ep:plan.optional_bypass_endpoints) optional.push_back(host_route(ep));
            for (auto const& a:plan.lan_bypass_routes) lan.push_back(prefix({a.family,a.address,a.bits}));
            if (mesh_.extra_routes(host_.context,optional.data(),optional.size(),lan.data(),lan.size())) return false;
        }
        nx_ip_network publication{
            .revision=revision_+1,.mtu=network.mtu,
            .addresses=addresses.data(),.address_count=addresses.size(),
            .include=include.data(),.include_count=include.size(),
            .exclude=exclude.data(),.exclude_count=exclude.size(),
        };
        if (!publication.revision || host_.publish(host_.context,generation_,&publication)) return false;
        revision_=publication.revision;
        network_=network;
        return true;
    }

    auto Device::install_map(map_session::State const& state,bool paths_only) -> bool {
        if (!port_ || failed_) return false;
        relay_dirty_=false;
        if (!paths_only) paths_.install(state);
        std::optional<wireguard_routes::DiscoveryLookup> wire_verified,peer_relay;
        if (options_.discover_paths) wire_verified=wireguard_routes::DiscoveryLookup{
            this, [](void* c,control::NodePublic const& node) {
                Key key;
                std::ranges::copy(node.view(),key.begin());
                return static_cast<Device*>(c)->paths_.verified(key);
            }};
        if (options_.discover_paths && !options_.force_relay) peer_relay=wireguard_routes::DiscoveryLookup{
            this, [](void* c,control::NodePublic const& node) {
                Key key;
                std::ranges::copy(node.view(),key.begin());
                auto target=static_cast<Device*>(c)->paths_.relay_target(key);
                return target ? std::optional(target->address) : std::nullopt;
            }};
        std::optional<wireguard_routes::EndpointReachable> reach;
        if (host_.flags&NX_IP_SYSTEM) reach=wireguard_routes::EndpointReachable{
            this, [](void* c,SocketAddress const& ep) {
                auto& d=*static_cast<Device*>(c);
                auto address=to_socket(ep);
                return d.mesh_.reachable(d.host_.context,&address.ip)!=0;
            }};
        wireguard_routes::Policy policy{
            .accept_routes=options_.accept_routes,.exit_node_name=options_.exit_node,
            .exit_node_allow_lan_access=options_.allow_lan,.force_relay_only=options_.force_relay,
            .advertise_routes=options_.advertised,.exit_nodes=options_.exit_nodes,
        };
        auto next=wireguard_routes::plan(state,policy,options_.mtu,mandatory_,Wall::now(),region_,wire_verified,
                                         optional_,reach,peer_relay);
        constexpr auto capacity=decltype(peers_)::capacity();
        if (!next || next->peers.size()>capacity || next->exit_peers.size()!=exits_.size()) return fail();
        auto const& api=services_.port;
        std::array<PeerChange,capacity> changes;
        {
            std::array<RouteBinding,capacity> live,desired;
            std::array<std::size_t,capacity*2> index;
            for (std::size_t i=0;i<peers_.size();++i) live[i]=binding(peers_[i].config);
            for (std::size_t i=0;i<next->peers.size();++i) desired[i]=binding(next->peers[i]);
            Reconcile plan{live.data(),desired.data(),peers_.size(),next->peers.size(),
                changes.data(),index.data(),2*next->peers.size(),next->exit_peers.data(),exits_.size()};
            if (wire::reconcile(&plan)) return fail();
        }
        state_ = nullptr;
        first_=end_=0;
        if (!paths_only) replies_.clear();
        if (relay_packets_) relay_packets_->clear();
        // Until compaction, tombstones record exactly which handles were
        // erased. A failed operation revokes every remaining live handle.
        std::array<Peer,capacity> handles{};
        bool erased=false;
        for (std::size_t i=0;i<peers_.size();++i) {
            auto& current=peers_[i];
            auto [target,action]=changes[i];
            if (action==wire_erase) {
                if (!api.erase_peer(port_.get(),current.handle)) return fail();
                if (paths_only) replies_.forget(current.handle);
                current.handle={};
                erased=true;
                continue;
            }
            if (target>=next->peers.size() || handles[target].generation) return fail();
            auto const& updated=next->peers[target];
            if (action==wire_repath) {
                auto& settings=current.config.settings;
                nx_socket_address endpoint{};
                if (!api.change_peer_path(port_.get(),current.handle,address_of(updated.settings.peer,endpoint),
                                          updated.settings.relay_only))
                    return fail();
                settings.peer=updated.settings.peer;
                settings.relay_only=updated.settings.relay_only;
            } else if (action!=wire_keep) return fail();
            current.config.not_after=updated.not_after;
            current.config.derp_path=updated.derp_path;
            handles[target]=current.handle;
        }
        if (erased) erase_if(peers_,[](ActivePeer const& p){return !p.handle.generation;});
        for (std::size_t i=0;i<next->peers.size();++i) {
            if (handles[i].generation) continue;
            auto& peer=next->peers[i];
            nx_socket_address endpoint{};
            auto const& settings=peer.settings;
            inplace_vector<nx_wg_prefix,control_messages::max_prefixes> allowed;
            for (auto const& p:settings.allowed_ips) allowed.push_back(std::bit_cast<nx_wg_prefix>(p));
            nx_wg_peer cfg{.allowed=allowed.data(),.count=allowed.size(),.endpoint=address_of(settings.peer,endpoint),
                           .mtu=settings.mtu,.relay_only=settings.relay_only};
            std::ranges::copy(settings.peer_public,cfg.public_key);
            auto added=api.add_peer(port_.get(),&cfg);
            if (!added.generation || added.slot>=capacity) return fail();
            peers_.push_back({added,std::move(peer)});
            handles[i]=added;
            for (auto const& route:allowed) {
                if (!route.bits && !peers_.back().config.is_exit_node) continue;
                if (!api.assign_route(port_.get(),added,&route)) return fail();
            }
        }
        direct_paths_=relay_paths_=unavailable_paths_=0;
        for (std::size_t i=0;i<peers_.size();++i) {
            auto& peer=peers_[i];
            positions_[peer.handle.slot]=static_cast<std::uint8_t>(i);
            auto const& settings=peer.config.settings;
            peer.relay=settings.relay_only ? paths_.relay_target(settings.peer_public) : std::nullopt;
            if (settings.relay_only) ++relay_paths_;
            else if (settings.peer) ++direct_paths_;
            else ++unavailable_paths_;
        }
        bool bindings_changed=false;
        for (std::size_t i=0;i<exits_.size();++i) {
            auto pos=next->exit_peers[i];
            if (pos<0 || static_cast<std::uint64_t>(pos)>next->peers.size()) return fail();
            auto bound=pos ? handles[static_cast<std::size_t>(pos)-1] : Peer{};
            if (!same_peer(exits_[i],bound)) {
                bindings_changed=true;
                exits_[i]=bound;
            }
        }
        // A path-only update can remove an exit or bring it back in a
        // different generation while the local network stays identical.
        uses_exit_=next->exit_node_peer_id.has_value();
        bypass_=next->lan_bypass_routes;
        if (!attach(*next,!paths_only || bindings_changed)) return fail();
        expires_=next->expires;
        state_=&state;
        publish_paths();
        return true;
    }

    auto Device::publish_paths() noexcept -> void {
        if (!path_snapshot_) return;
        nx_mesh_path_counts counts{};
        if (state_) {
            counts.generation=generation_;
            counts.direct=direct_paths_;
            for (auto const& peer:peers_) {
                if (peer.relay) ++counts.peer_relay;
                else if (peer.config.settings.relay_only && peer.config.derp_path && relay_ready_ && !relay_dirty_)
                    ++counts.infrastructure_relay;
            }
            counts.unavailable=unavailable_paths_ + relay_paths_ - counts.peer_relay - counts.infrastructure_relay;
        }
        path_snapshot_->publish(counts);
    }

    auto Device::revoke() noexcept -> void {
        state_=nullptr;
        publish_paths();
        replies_.clear();
        paths_.clear();
        relay_dirty_=false;
        uses_exit_=false;
        bypass_.clear();
        expires_.reset();
        first_=end_=0;
        if (port_) for (auto const& peer:peers_)
            if (peer.handle.generation && !services_.port.erase_peer(port_.get(),peer.handle)) failed_=true;
        peers_.clear();
        relay_packets_.reset();
        peer_relay_input_.clear();
        std::ranges::fill(exits_,Peer{});
        if (network_) {
            network_.reset();
            nx_ip_network withdrawal{.revision=++revision_,.flags=NX_IP_WITHDRAWN};
            if (host_.publish(host_.context,generation_,&withdrawal)) failed_=true;
        }
    }
    auto Device::exit_region(map_session::State const* next) const noexcept -> std::uint16_t {
        auto const* state=next ? next : state_;
        if (!state || options_.exit_node.empty()) return 0;
        auto now=Wall::now();
        auto id=wireguard_routes::detail::resolve_exit(state->peers(),options_.exit_node,now);
        if (!id) return 0;
        for (auto const& peer:state->peers()) {
            if (peer.id!=id || peer.home_derp<=0 || peer.home_derp>65535) continue;
            bool direct=false;
            if (!options_.force_relay) {
                if (options_.discover_paths) {
                    if (next) direct=paths_.would_keep_verified(peer,next->peers(),now);
                    else {
                        Key key;
                        std::ranges::copy(peer.key.view(),key.begin());
                        direct=paths_.verified(key).has_value();
                    }
                } else direct=std::ranges::any_of(peer.endpoints,[&](auto const& ep) {
                    auto addr=to_socket({ep.family,ep.address,ep.port});
                    return !(host_.flags&NX_IP_SYSTEM) || mesh_.reachable(host_.context,&addr.ip)!=0;
                });
            }
            return direct ? 0 : static_cast<std::uint16_t>(peer.home_derp);
        }
        return 0;
    }
    auto Device::install(map_session::State const& state,std::uint64_t installed) -> bool {
        if (state_==&state && network_ && !relay_dirty_ && !failed_ && state.dns_only_since(installed) &&
            (!expires_ || Wall::now()<*expires_)) return true;
        return install_map(state,false);
    }
    auto Device::update_paths() -> bool { return !state_ || install_map(*state_,true); }

    auto Device::protect(std::span<nx_socket_address const> addresses) -> bool {
        bool changed=false;
        for (auto const& addr:addresses) {
            auto ep=from_socket(addr);
            auto width=wireguard_routes::detail::ip_bytes(ep.family);
            if (!width || std::ranges::all_of(std::span(ep.address).first(width),[](auto b){return !b;})) continue;
            ep.port=0;
            auto same=[&](auto const& x){return x.family==ep.family && x.address==ep.address;};
            if (std::ranges::any_of(mandatory_,same) || std::ranges::any_of(optional_,same)) continue;
            optional_.push_back(ep);
            changed=true;
        }
        return !changed || update_paths();
    }
}
