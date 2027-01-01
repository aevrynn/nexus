module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
module plugin.netbird.worker;
import std;
import plugin.netbird.config;
import plugin.netbird.ice;
import plugin.netbird.network_map;
import plugin.netbird.routes;
import plugin.sdk.bytes;

namespace netbird {
    static auto wire_prefixes(std::span<Prefix const> a,std::span<Prefix const> b) noexcept -> bool {
        return std::ranges::equal(a,b,same_prefix);
    }
    static auto same_routes(PeerRoutes const& a,PeerRoutes const& b) noexcept -> bool {
        return a.key==b.key && wire_prefixes(a.allowed,b.allowed) && wire_prefixes(a.routes,b.routes);
    }
    auto Worker::withdraw() noexcept -> void {
        if (revision_) {
            revision_=0;
            nx_ip_network state{.revision=++last_revision_,.flags=NX_IP_WITHDRAWN};
            (void)ip_.publish(ip_.context,generation_,&state);
        }
        teardown();
        network_.reset();
        outer_filter_={};
        published_routes_.reset();
        domain_routes_.clear();
        dns_routes_.clear();
        dns_expiry_=never;
        protected_.clear();
        stage_underlay_.clear();
        exits_.clear();
        {
            std::lock_guard lock(config_.status_lock);
            config_.known.clear();
            config_.registered=false;
            config_.paths={};
            config_.dns={};
            config_.route_domains.clear();
            config_.route_requests.clear();
            ++config_.route_policy;
        }
        host_.metadata_changed(ip_.context);
    }
    auto Worker::publish(RoutePlan const& plan) -> bool {
        nx_ip_network state{
            .revision=last_revision_+1,.mtu=plan.mtu,.flags=plan.flags,
            .addresses=plan.addresses.data(),.address_count=plan.addresses.size(),
            .include=plan.routes.data(),.include_count=plan.routes.size(),
            .outer_peers=protected_.data(),.outer_peer_count=protected_.size(),
        };
        if (!state.revision || ip_.publish(ip_.context,generation_,&state)) return false;
        revision_=last_revision_=state.revision;
        return true;
    }
    auto Worker::sync_peers(RoutePlan& plan,bool rebuild,std::uint64_t now) -> bool {
        if (rebuild) {
            teardown();
            if (!make_port(now)) return false;
        }
        input_.reset();
        turn_input_.clear();
        auto const& api=config_.wireguard;
        auto contains_prefix=[](std::span<Prefix const> route,Prefix const& prefix) {
            return std::ranges::any_of(route,[&](auto const& other){return same_prefix(other,prefix);});
        };
        for (auto& peer:peers_) {
            auto desired=std::ranges::lower_bound(plan.peers,peer.key,std::less<>{},&PeerRoutes::key);
            if (!peer.handle.generation) continue;
            if (desired==plan.peers.end() || desired->key!=peer.key || desired->allowed.empty()) {
                if (!api.erase_peer(port_.get(),peer.handle)) return false;
                peer.handle={};
                peer.path.reset();
                continue;
            }
            for (auto const& route:peer.routes.routes)
                if (!contains_prefix(desired->routes,route) && !api.remove_route(port_.get(),peer.handle,&route)) return false;
        }
        std::vector<Peer> updated;
        updated.reserve(plan.peers.size());
        auto own_key=nexus::bytes::encode_base64(config_.node_public);
        positions_.fill(static_cast<std::uint8_t>(max_peers));
        for (auto& proposed:plan.peers) {
            auto* previous=find(proposed.key);
            std::vector<Prefix> former_routes;
            if (previous) {
                updated.push_back(std::move(*previous));
                auto& peer=updated.back();
                if (peer.handle.generation) {
                    if (!wire_prefixes(peer.routes.allowed,proposed.allowed) &&
                        !api.replace_allowed(port_.get(),peer.handle,proposed.allowed.data(),proposed.allowed.size())) return false;
                    former_routes=std::move(peer.routes.routes);
                }
                peer.routes=std::move(proposed);
            } else {
                auto relay_id=relay::peer_id(config_.keys,proposed.key);
                if (!relay_id) return false;
                auto controller=own_key>nexus::bytes::encode_base64(proposed.key);
                updated.emplace_back(Peer{.key=proposed.key,.relay_id=*relay_id,
                    .routes=std::move(proposed),.controller=controller});
            }
            auto& peer=updated.back();
            if (peer.routes.allowed.empty()) continue;
            if (!peer.handle.generation) {
                nx_wg_peer setup{.allowed=peer.routes.allowed.data(),.count=peer.routes.allowed.size(),
                                 .mtu=plan.mtu,.relay_only=1};
                std::ranges::copy(peer.key,setup.public_key);
                peer.handle=api.add_peer(port_.get(),&setup);
                if (!peer.handle.generation || peer.handle.slot>=positions_.size()) return false;
            }
            for (auto const& route:peer.routes.routes)
                if (!contains_prefix(former_routes,route) && !api.assign_route(port_.get(),peer.handle,&route)) return false;
            positions_[peer.handle.slot]=static_cast<std::uint8_t>(updated.size()-1);
        }
        peers_=std::move(updated);
        return true;
    }
    auto Worker::install_routes(NetworkMap const& next,std::uint64_t now) -> bool {
        if (next.peers.size()>max_peers) return false;
        auto prepared=plan(next,config_,domain_routes_,dns_routes_);
        if (!prepared) return false;
        auto same_plan=network_ && std::ranges::equal(peers_,prepared->peers,
            [](Peer const& current,PeerRoutes const& peer){return same_routes(current.routes,peer);});
        auto same_local=network_ && published_routes_ && published_routes_->mtu==prepared->mtu &&
            wire_prefixes(network_->local.addresses,next.local.addresses);
        if (!same_plan || !same_local) {
            OuterFilter next_filter;
            next_filter.assign(*prepared);
            std::erase_if(protected_,[&](auto const& peer){return !next_filter.permits(peer);});
            if (!sync_peers(*prepared,!same_local,now)) return false;
            if (replies_) replies_->clear();
            if (!publish(*prepared)) return false;
            outer_filter_=std::move(next_filter);
        } else if (replies_ && !std::ranges::equal(network_->peer_rules,next.peer_rules,same_rule)) {
            replies_->clear();
        }
        exits_.clear();
        for (auto const& key:prepared->views) {
            auto* peer=key ? find(*key) : nullptr;
            exits_.push_back(peer ? peer->handle : nx_wg_handle{});
        }
        if (!same_plan || !same_local) {
            prepared->peers.clear();
            prepared->views.clear();
            published_routes_.emplace(std::move(*prepared));
        }
        return true;
    }
    auto Worker::install(NetworkMap next,std::uint64_t now) -> bool {
        if (network_ && next.serial<network_->serial) return true;
        auto rules=domain_routes(next,config_);
        bool changed=rules!=domain_routes_;
        if (changed) {
            std::erase_if(dns_routes_,[&](auto const& learned) {
                auto* previous=domain_owner(domain_routes_,learned.name);
                auto* current=domain_owner(rules,learned.name);
                return !previous || !current || *previous!=*current;
            });
            domain_routes_=std::move(rules);
        }
        if (!install_routes(next,now)) return false;
        network_.emplace(std::move(next));
        std::vector<Key> known;
        known.reserve(peers_.size());
        for (auto const& peer:peers_) known.push_back(peer.key);
        std::ranges::sort(known);
        {
            std::lock_guard lock(config_.status_lock);
            config_.registered=true;
            config_.needs_login=false;
            config_.known=std::move(known);
            config_.dns=std::move(network_->dns);
            if (changed) {
                ++config_.route_policy;
                config_.route_requests.clear();
                config_.route_domains.clear();
                for (auto const& route:domain_routes_) config_.route_domains.push_back(route.pattern);
            }
        }
        update_paths();
        host_.metadata_changed(ip_.context);
        assign_relays();
        notify(turn_slot);
        wake();
        return true;
    }
    auto Worker::apply_dns_routes(std::uint64_t now) -> bool {
        if (!network_ || domain_routes_.empty()) return true;
        std::vector<std::pair<std::uint64_t,DnsRouteRequest>> pending;
        if (config_.route_pending.exchange(false,std::memory_order_acquire)) {
            std::lock_guard lock(config_.status_lock);
            for (auto& [ticket,request]:config_.route_requests)
                if (!request.status && !request.answers.empty()) {
                    pending.emplace_back(ticket,std::move(request));
                    request.answers.clear();
                }
        }
        auto changed=now>=dns_expiry_ &&
            std::erase_if(dns_routes_,[&](auto const& route){return route.expires<=now;})!=0;
        for (auto& [id,request]:pending) {
            (void)id;
            auto* rule=domain_owner(domain_routes_,request.name);
            request.status=-1;
            if (!rule) continue;
            std::vector<LearnedRoute> additions;
            additions.reserve(request.answers.size());
            for (auto const& answer:request.answers) {
                auto const& ip=answer.address;
                if (!std::ranges::contains(network_->local.addresses,ip.family,&Prefix::family) ||
                    local(ip) || !ice::usable({.ip=ip,.port=1}) ||
                    std::ranges::any_of(protected_,[&](auto const& peer){return same_address(ip,peer.ip);})) break;
                Prefix prefix{.family=ip.family,.bits=static_cast<std::uint8_t>(ip.family==4 ? 32 : 128)};
                std::ranges::copy(ip.bytes,prefix.address);
                additions.push_back({request.name,prefix,rule->keep ? never :
                    now+std::uint64_t(std::max(answer.ttl_seconds,5u))*second});
            }
            if (additions.size()!=request.answers.size()) continue;
            auto existing_route=[&](LearnedRoute const& route) {
                return std::ranges::find_if(dns_routes_,[&](auto const& current) {
                    return current.name==route.name && same_prefix(current.prefix,route.prefix);
                });
            };
            auto needed=std::ranges::count_if(additions,[&](auto const& route){return existing_route(route)==dns_routes_.end();});
            if (dns_routes_.size()+static_cast<std::size_t>(needed)>512) continue;
            for (auto& route:additions) {
                auto old=existing_route(route);
                if (old!=dns_routes_.end()) old->expires=std::max(old->expires,route.expires);
                else {
                    dns_routes_.push_back(std::move(route));
                    changed=true;
                }
            }
            request.status=1;
        }
        if (changed && !install_routes(*network_,now)) return false;
        if (changed) assign_relays();
        if (changed || !pending.empty() || now>=dns_expiry_) {
            dns_expiry_=never;
            for (auto const& route:dns_routes_) dns_expiry_=std::min(dns_expiry_,route.expires);
        }
        if (!pending.empty()) {
            std::lock_guard lock(config_.status_lock);
            for (auto const& [id,result]:pending) {
                auto request=config_.route_requests.find(id);
                if (request!=config_.route_requests.end()) request->second.status=result.status;
            }
        }
        return true;
    }
    auto Worker::protect(std::span<nx_socket_address const> addresses) -> int {
        if (!std::ranges::all_of(addresses,[&](auto const& peer){return allowed_outer(peer);})) return -1;
        if (!(ip_.flags&NX_IP_SYSTEM)) return 0;
        auto previous=protected_.size();
        for (auto const& address:addresses) {
            if (std::ranges::any_of(protected_,[&](auto const& existing){
                return same_address(existing.ip,address.ip) && existing.port==address.port;
            })) continue;
            if (protected_.size()==256) {
                protected_.resize(previous);
                return -1;
            }
            protected_.push_back(address);
        }
        if (published_routes_ && protected_.size()!=previous && !publish(*published_routes_)) {
            protected_.resize(previous);
            return -1;
        }
        return 0;
    }
}
