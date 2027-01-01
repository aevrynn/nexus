module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
export module plugin.netbird;
import std;
import plugin.netbird.auth;
import plugin.netbird.config;
import plugin.netbird.dns;
import plugin.netbird.ice;
import plugin.netbird.login;
import plugin.netbird.management;
import plugin.netbird.network_map;
import plugin.netbird.protocol;
import plugin.netbird.relay;
import plugin.netbird.relay_quic;
import plugin.netbird.routes;
import plugin.netbird.signal;
import plugin.netbird.turn;
import plugin.sdk.bytes;
import plugin.sdk.stun;

namespace netbird {
    inline constexpr auto second=std::uint64_t{1'000'000'000};
    inline constexpr auto never=std::numeric_limits<std::uint64_t>::max();
    inline constexpr std::size_t max_peers=64;
    inline constexpr std::size_t foreign_relay_limit=4;
    enum Slot : std::size_t {
        management_slot,signal_slot,relay_slot,stun_slot,turn_slot,login_slot,foreign_slot,
        channel_count=foreign_slot+foreign_relay_limit,
    };
    inline constexpr nx_option_text dial_roles[]{text("management"),text("signal"),text("relay")};
    inline auto same(nx_wg_handle a,nx_wg_handle b) noexcept -> bool {
        return a.slot==b.slot && a.generation==b.generation;
    }
    inline auto wire_prefixes(std::span<Prefix const> a,std::span<Prefix const> b) noexcept -> bool {
        return std::ranges::equal(a,b,same_prefix);
    }
    inline auto same_routes(PeerRoutes const& a,PeerRoutes const& b) noexcept -> bool {
        return a.key==b.key && wire_prefixes(a.allowed,b.allowed) && wire_prefixes(a.routes,b.routes);
    }
    struct Channel {
        std::uint64_t id=0,retry=0;
        bool active=false;
    };
    struct Peer {
        Key key;
        relay::PeerId relay_id;
        nx_wg_handle handle{};
        PeerRoutes routes;
        std::optional<ice::Path> path;
        std::unique_ptr<ice::Peer> ice;
        std::uint64_t offer_at=0;
        std::optional<Address> relay_instance;
        std::size_t relay_slot_index=channel_count;
        bool controller=false;
    };

    class Worker {
        struct RelayedPacket {
            Key sender;
            Buffer wire;
        };
        struct ForeignRelay {
            std::optional<Address> address;
            std::optional<relay::Client> client;
        };
        Config& config_;
        nx_ip_host_v1 const& ip_;
        nx_mesh_host_v1 const& host_;
        std::uint64_t generation_;
        std::unique_ptr<nx_wg_port,decltype(nx_wireguard_port_v1::destroy)> port_;
        std::vector<Peer> peers_;
        std::array<std::uint8_t,max_peers> positions_{};
        std::optional<NetworkMap> network_;
        std::optional<Local> login_local_;
        std::optional<Servers> servers_;
        std::optional<std::chrono::system_clock::time_point> expires_;
        std::array<Channel,channel_count> channels_{};
        std::optional<management::Client> management_;
        std::optional<login::Flow> login_;
        std::optional<signal::Client> signal_;
        std::optional<relay::Client> relay_;
        std::optional<relay::Quic> relay_quic_;
        std::array<ForeignRelay,foreign_relay_limit> foreign_relays_;
        std::optional<Address> signal_address_,relay_address_;
        std::optional<Address> stun_address_;
        std::optional<Address> turn_address_;
        std::optional<turn::Client> turn_;
        std::optional<std::size_t> turn_index_;
        std::deque<RelayedPacket> turn_input_;
        std::uint64_t turn_now_=0;
        std::optional<nx_socket_address> stun_peer_,mapped_;
        ice::stun::Transaction stun_id_{};
        std::uint64_t stun_at_=0,stun_until_=0;
        std::size_t relay_index_=0;
        bool relay_resolving_=false,relay_ws_only_=false,relay_fallback_=false;
        std::vector<nx_wg_handle> exits_;
        std::optional<nx_wg_delivery> input_;
        std::unique_ptr<Replies> replies_;
        std::vector<nx_socket_address> protected_;
        OuterFilter outer_filter_;
        std::optional<RoutePlan> published_routes_;
        std::vector<DomainRoute> domain_routes_;
        std::vector<LearnedRoute> dns_routes_;
        std::uint64_t dns_expiry_=never;
        std::vector<nx_socket_address> stage_underlay_;
        std::uint64_t revision_=0,last_revision_=0;
        bool closed_=false;
        bool failed_=false;
        bool paused_=false;

        static auto owner(void* context) noexcept -> Worker& { return *static_cast<Worker*>(context); }
        auto notify(Slot slot) noexcept -> void { host_.signal(ip_.context,slot); }
        auto wake() noexcept -> void { ip_.wake(ip_.context,generation_); }
        auto get(nx_wg_handle handle) noexcept -> Peer* {
            if (!handle.generation || handle.slot>=positions_.size()) return nullptr;
            auto index=positions_[handle.slot];
            return index<peers_.size() && same(peers_[index].handle,handle) ? &peers_[index] : nullptr;
        }
        auto find(Key const& key) noexcept -> Peer* {
            auto it=std::ranges::find(peers_,key,&Peer::key);
            return it!=peers_.end() ? &*it : nullptr;
        }
        auto authorized() const noexcept -> bool {
            return network_.has_value() && (!expires_ || std::chrono::system_clock::now()<*expires_);
        }
        auto addresses() const noexcept -> std::span<Prefix const> { return network_ ? std::span(network_->local.addresses) : std::span<Prefix const>{}; }
        auto local(nx_ip_address const& address) const noexcept -> bool {
            return std::ranges::any_of(addresses(),[&](auto const& item){return same_address(to_address(item),address);});
        }
        auto allowed_outer(nx_socket_address const& address) const noexcept -> bool {
            return outer_filter_.permits(address);
        }
        auto relay_at(std::size_t index) const noexcept -> relay::Client const* {
            if (index==relay_slot) return relay_ ? &*relay_ : nullptr;
            if (index>=foreign_slot && index<channel_count) {
                auto const& client=foreign_relays_[index-foreign_slot].client;
                if (client) return &*client;
            }
            return nullptr;
        }
        auto relay_ready(Peer const& peer) const noexcept -> bool {
            auto* client=relay_at(peer.relay_slot_index);
            return client && client->ready() && client->online(peer.relay_id);
        }
        auto write_udp(nx_socket_address const& target,Bytes bytes) noexcept -> int {
            nx_ip_datagram packet{target,bytes.data(),bytes.size()};
            return host_.send_udp(ip_.context,&packet);
        }
        auto write_ice(ice::Path const& target,Bytes wire,std::uint64_t now) -> int {
            if (!allowed_outer(target.address)) return -1;
            if (!target.via_turn) {
                if ((ip_.flags&NX_IP_SYSTEM) && host_.reachable &&
                    host_.reachable(ip_.context,&target.address.ip)!=1) {
                    if (stage_underlay_.size()<64 &&
                        std::ranges::none_of(stage_underlay_,[&](auto const& address){return ice::equal(address,target.address);}))
                        stage_underlay_.push_back(target.address);
                    return 0;
                }
                return write_udp(target.address,wire);
            }
            if (!turn_) return -1;
            return turn_->send(target.address,wire,now,[this](auto const& server,Bytes data){return write_udp(server,data);});
        }
        auto receive_ice(ice::Path const& source,Bytes wire,std::uint64_t now) -> bool {
            auto packet=ice::parse(wire);
            if (!packet) return false;
            for (auto& peer:peers_)
                if (peer.ice && peer.ice->receive(source,wire,*packet,now,
                    [this,now](auto const& target,Bytes data){return write_ice(target,data,now);})) break;
            return true;
        }
        auto receive_auxiliary(nx_socket_address const& source,Bytes wire,std::uint64_t now) -> bool {
            if (relay_quic_ && relay_quic_->accept(source,wire)) return true;
            if (turn_ && turn_->receive(source,wire,now,[&](auto const& peer,Bytes data) {
                if (!allowed_outer(peer) || receive_ice({peer,true},data,now)) return;
                auto endpoint=std::ranges::find(peers_,std::optional(ice::Path{peer,true}),&Peer::path);
                if (endpoint!=peers_.end() && turn_input_.size()<32)
                    turn_input_.push_back({endpoint->key,Buffer(data.begin(),data.end())});
            })) return true;
            auto header=ice::stun::parse_message(wire);
            if (!header) return false;
            if (stun_peer_ && ice::equal(source,*stun_peer_) && now<stun_until_ && header->transaction==stun_id_) {
                auto result=ice::stun::parse_response(wire,stun_id_);
                if (result) {
                    auto address=ice::socket(result->mapped);
                    if (ice::usable(address) && (!mapped_ || !ice::equal(*mapped_,address))) {
                        mapped_=address;
                        for (auto& peer:peers_) peer.offer_at=0;
                    }
                    stun_until_=0;
                }
                return true;
            }
            (void)receive_ice({source,false},wire,now);
            return true;
        }
        auto write_relay(nx_wg_handle handle,Bytes bytes) -> int {
            auto* peer=get(handle);
            if (!peer) return -1;
            if (peer->path && peer->path->via_turn &&
                (!relay_ready(*peer) || bytes.size()<=relay::quic_datagram_limit-relay::header)) {
                auto result=write_ice(*peer->path,bytes,turn_now_);
                if (result>0 || !relay_ready(*peer)) return result;
            }
            if (!relay_ready(*peer)) return -1;
            auto index=peer->relay_slot_index;
            auto quic=index==relay_slot && relay_quic_.has_value();
            if (quic && bytes.size()>relay::quic_datagram_limit-relay::header) {
                relay_fallback_=true;
                return 0;
            }
            auto& client=index==relay_slot ? *relay_ : *foreign_relays_[index-foreign_slot].client;
            auto result=client.enqueue(peer->relay_id,bytes);
            if (result>0 && !quic) notify(static_cast<Slot>(index));
            return result;
        }
        auto read_relay(std::size_t index,relay::PeerId const& id,Bytes wire,std::uint64_t now) -> bool {
            auto it=std::ranges::find(peers_,id,&Peer::relay_id);
            if (it==peers_.end() || !port_ || !authorized() || it->relay_slot_index!=index) return true;
            if (!config_.wireguard.receive_relay(port_.get(),it->key.data(),wire.data(),wire.size(),now)) return false;
            wake();
            return true;
        }
        auto source_allowed(nx_wg_handle handle,Flow const& flow,std::uint64_t now) const noexcept -> bool {
            if (replies_ && replies_->allows(flow,handle,now)) return true;
            return network_ && local(flow.ip(false)) && permits(network_->peer_rules,flow,true);
        }
        auto make_port(std::uint64_t now) -> bool {
            nx_wg_callbacks calls{
                .context=this,
                .allows=[](void* c,nx_socket_address const* address) noexcept -> int {
                    return owner(c).allowed_outer(*address);
                },
                .allows_peer=[](void* c,nx_wg_handle handle,nx_socket_address const* address) noexcept -> int {
                    auto* peer=owner(c).get(handle);
                    return peer && peer->path==ice::Path{*address,false};
                },
                .allows_exit=[](void* c,nx_wg_handle handle,std::uint8_t family) noexcept -> int {
                    auto& self=owner(c);
                    auto* peer=self.get(handle);
                    return peer && (peer->path || self.relay_ready(*peer)) &&
                        std::ranges::any_of(peer->routes.allowed,[&](auto const& prefix) {
                            return prefix.family==family && prefix.bits==0;
                        });
                },
                .allows_exit_reply=[](void* c,nx_wg_handle handle, std::uint8_t const* data,std::size_t size,std::uint64_t now)
                    noexcept -> int {
                    auto& self=owner(c);
                    auto flow=packet_flow(self.config_.wireguard,{data,size});
                    return flow && self.replies_ && self.replies_->allows(*flow,handle,now);
                },
                .receive_auxiliary=[](void* c,nx_socket_address const* source,std::uint8_t const* wire,std::size_t size,
                                      std::uint64_t now) noexcept -> int {
                    try { return owner(c).receive_auxiliary(*source,{wire,size},now); }
                    catch (...) { owner(c).failed_=true; return 1; }
                },
                .send_relay=[](void* c,nx_wg_handle handle,std::uint8_t const* data,std::size_t size) noexcept -> int {
                    try { return owner(c).write_relay(handle,{data,size}); }
                    catch (...) { owner(c).failed_=true; return -1; }
                },
                .send_udp=[](void* c,nx_socket_address const* target,std::uint8_t const* data,std::size_t size) noexcept -> int {
                    return owner(c).write_udp(*target,{data,size});
                },
                .receive_udp=[](void* c,nx_socket_address* source,std::uint8_t* data,std::size_t size,std::size_t* length)
                    noexcept -> int {
                    auto& self=owner(c);
                    return self.host_.receive_udp(self.ip_.context,source,data,size,length);
                },
            };
            auto* udp=nx_mesh_udp_batch(&host_);
            auto* root=config_.keys.host;
            if (udp && config_.batch) port_.reset(config_.batch->create(root,config_.node_secret.data(),&calls,udp));
            else port_.reset(config_.wireguard.create(root,config_.node_secret.data(),&calls));
            return port_ && config_.wireguard.open(port_.get(),&host_.local,now);
        }
        auto teardown() noexcept -> void {
            for (auto& peer:peers_) peer.handle={};
            peers_.clear();
            turn_input_.clear();
            input_.reset();
            if (replies_) replies_->clear();
            port_.reset();
        }
        auto update_paths() noexcept -> void {
            nx_mesh_path_counts counts{.generation=revision_ ? generation_ : 0};
            if (revision_) for (auto const& peer:peers_) {
                if (peer.path && !peer.path->via_turn) ++counts.direct;
                else if (peer.path || relay_ready(peer)) ++counts.infrastructure_relay;
                else ++counts.unavailable;
            }
            std::lock_guard lock(config_.status_lock);
            config_.paths=counts;
        }
        auto withdraw() noexcept -> void {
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
        auto forget_foreign(std::size_t index) noexcept -> void {
            auto& relay=foreign_relays_[index-foreign_slot];
            relay.address.reset();
            relay.client.reset();
            auto& channel=channels_[index];
            channel.active=false;
            channel.retry=0;
            notify(static_cast<Slot>(index));
        }
        auto assign_relays() -> void {
            std::array<std::vector<relay::PeerId>,1+foreign_relay_limit> subscriptions;
            std::optional<Address> home;
            if (relay_ && relay_->ready()) home=service_address(config_.keys,relay_->instance(),"rels://");
            auto configured=[&](Address const& address) {
                return servers_ && std::ranges::any_of(servers_->relays,[&](std::string const& url){
                    return service_address(config_.keys,url,"rels://")==address;
                });
            };
            auto wanted=[&](Peer const& peer) {
                return peer.handle.generation && home && peer.relay_instance;
            };
            for (std::size_t i=0;i<foreign_relays_.size();++i) {
                auto const& other=foreign_relays_[i];
                if (other.address && (!configured(*other.address) || std::ranges::none_of(peers_,[&](Peer const& peer){
                    return wanted(peer) && !peer.controller && peer.relay_instance!=home &&
                        peer.relay_instance==other.address;
                }))) forget_foreign(foreign_slot+i);
            }
            for (auto& peer:peers_) {
                peer.relay_slot_index=channel_count;
                if (!wanted(peer)) continue;
                if (peer.controller || peer.relay_instance==home) {
                    peer.relay_slot_index=relay_slot;
                    subscriptions.front().push_back(peer.relay_id);
                    continue;
                }
                if (!configured(*peer.relay_instance)) continue;
                auto other=std::ranges::find(foreign_relays_,peer.relay_instance,&ForeignRelay::address);
                if (other==foreign_relays_.end()) {
                    other=std::ranges::find(foreign_relays_,std::optional<Address>{},&ForeignRelay::address);
                    if (other==foreign_relays_.end()) continue;
                    other->address=peer.relay_instance;
                }
                auto index=static_cast<std::size_t>(other-foreign_relays_.begin());
                peer.relay_slot_index=foreign_slot+index;
                subscriptions[index+1].push_back(peer.relay_id);
            }
            if (relay_) relay_->replace_subscriptions(std::move(subscriptions.front()));
            notify(relay_slot);
            for (std::size_t i=0;i<foreign_relays_.size();++i) {
                auto& other=foreign_relays_[i];
                if (!other.address) continue;
                if (other.client) other.client->replace_subscriptions(std::move(subscriptions[i+1]));
                notify(static_cast<Slot>(foreign_slot+i));
            }
            update_paths();
        }
        auto publish(RoutePlan const& plan) -> bool {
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
        auto sync_peers(RoutePlan& plan,bool rebuild,std::uint64_t now) -> bool {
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
        auto install_routes(NetworkMap const& next,std::uint64_t now) -> bool {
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
        auto install(NetworkMap next,std::uint64_t now) -> bool {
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
        auto apply_dns_routes(std::uint64_t now) -> bool {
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
        auto install_servers(Servers update) -> bool {
            std::optional<Address> signal;
            if (update.signal && update.signal->protocol==HostProtocol::https)
                signal=update.signal->uri.starts_with("https://")
                    ? service_address(config_.keys,update.signal->uri,"https://")
                    : parse_address(config_.keys,update.signal->uri,443);
            if (update.signal && !signal) return false;
            bool signal_changed=!servers_ || signal_address_!=signal || servers_->token!=update.token;
            bool relay_changed=!servers_ || servers_->relays!=update.relays || servers_->token!=update.token ||
                servers_->token_payload!=update.token_payload || servers_->token_signature!=update.token_signature;
            auto stun_changed=!servers_ || servers_->stun!=update.stun;
            auto turn_changed=!servers_ || servers_->turn!=update.turn;
            if (turn_changed) turn_.reset();
            servers_.emplace(std::move(update));
            if (turn_ && turn_index_) turn_->credentials(servers_->turn[*turn_index_]);
            signal_address_=std::move(signal);
            if (signal_changed) {
                signal_.reset();
                if (channels_[signal_slot].active) channels_[signal_slot].active=false;
                channels_[signal_slot].retry=0;
                notify(signal_slot);
            }
            if (relay_changed) {
                relay_.reset();
                relay_quic_.reset();
                relay_resolving_=relay_ws_only_=relay_fallback_=false;
                for (auto& peer:peers_) peer.offer_at=0;
                for (std::size_t i=foreign_slot;i<channel_count;++i) forget_foreign(i);
                relay_address_.reset();
                relay_index_=0;
                if (channels_[relay_slot].active) channels_[relay_slot].active=false;
                channels_[relay_slot].retry=0;
                notify(relay_slot);
                assign_relays();
            }
            if (stun_changed && !(ip_.flags&NX_IP_DETOUR)) {
                stun_address_.reset();
                stun_peer_.reset();
                mapped_.reset();
                for (auto const& server:servers_->stun) {
                    auto uri=std::string_view(server.uri);
                    if (server.protocol!=HostProtocol::udp || !uri.starts_with("stun:")) continue;
                    uri.remove_prefix(5);
                    if (uri.starts_with("//")) uri.remove_prefix(2);
                    stun_address_=parse_address(config_.keys,uri,3478);
                    if (stun_address_) break;
                }
                channels_[stun_slot].active=false;
                channels_[stun_slot].retry=0;
                stun_at_=0;
                notify(stun_slot);
            }
            if (turn_changed && !(ip_.flags&NX_IP_DETOUR)) {
                turn_address_.reset();
                turn_index_.reset();
                for (std::size_t i=0;i<servers_->turn.size();++i) {
                    if (auto server=turn::endpoint(config_.keys,servers_->turn[i])) {
                        turn_address_=std::move(server);
                        turn_index_=i;
                        break;
                    }
                }
                channels_[turn_slot].active=false;
                channels_[turn_slot].retry=0;
                notify(turn_slot);
            }
            return true;
        }
        auto accept_update(Bytes bytes,bool login,std::uint64_t now) -> bool {
            auto next=parse_update(bytes,config_.keys,login);
            if (!next) return false;
            if (next->expire_set) expires_=next->expiry;
            if (expires_ && std::chrono::system_clock::now()>=*expires_) {
                login_required();
                return false;
            }
            if (next->servers && !install_servers(std::move(*next->servers))) return false;
            if (login) {
                login_local_=std::move(next->local);
                set_login_url({});
                login_.reset();
            }
            if (next->network && next->network->local.addresses.empty()) {
                if (next->local) next->network->local=std::move(*next->local);
                else if (network_) next->network->local=network_->local;
                else if (login_local_) next->network->local=*login_local_;
            }
            return !next->network || install(std::move(*next->network),now);
        }
        auto login_required() -> void {
            std::lock_guard lock(config_.status_lock);
            config_.needs_login=true;
        }
        auto set_login_url(std::string_view url) -> void {
            {
                std::lock_guard lock(config_.status_lock);
                if (config_.login_url==url) return;
                config_.login_url=url;
            }
            if (host_.login) host_.login(ip_.context,text(url));
            host_.metadata_changed(ip_.context);
        }
        auto start_login(Bytes payload,std::uint64_t now) -> bool {
            auto provider=login::provider(config_.keys,payload);
            if (!provider) return false;
            login_.emplace(config_.keys,host_,std::move(*provider),now);
            notify(login_slot);
            return true;
        }
        auto ice_peer(Peer& peer) -> ice::Peer* {
            if (ip_.flags&NX_IP_DETOUR) return nullptr;
            if (!peer.ice)
                peer.ice=std::make_unique<ice::Peer>(config_.keys,peer.controller);
            return peer.ice->local_user().empty() ? nullptr : peer.ice.get();
        }
        auto send_offer(Peer& peer,signal::Kind kind) -> bool {
            if (!signal_) return false;
            auto* checks=ice_peer(peer);
            signal::Message message{.kind=kind,.payload=checks ? checks->credentials() : ":",
                                    .wireguard_port=host_.local.port};
            if (checks) message.session.assign(checks->session().begin(),checks->session().end());
            if (relay_ && relay_->ready()) message.relay=relay_->instance();
            if (!signal_->enqueue(peer.key,message)) return false;
            if (checks) {
                auto candidate=ice::advertise(config_.keys,host_.local,ice::CandidateType::host);
                if (candidate) (void)signal_->enqueue(peer.key,signal::Message{
                    .kind=signal::Kind::candidate,.payload=std::move(*candidate)});
                if (mapped_) {
                    candidate=ice::advertise(config_.keys,*mapped_,ice::CandidateType::reflexive);
                    if (candidate) (void)signal_->enqueue(peer.key,signal::Message{
                        .kind=signal::Kind::candidate,.payload=std::move(*candidate)});
                }
                if (auto address=turn_ ? turn_->address() : std::nullopt) {
                    candidate=ice::advertise(config_.keys,*address,ice::CandidateType::relay);
                    if (candidate) (void)signal_->enqueue(peer.key,signal::Message{
                        .kind=signal::Kind::candidate,.payload=std::move(*candidate)});
                }
            }
            notify(signal_slot);
            return true;
        }
        auto signal_message(Key const& from,signal::Message const& message,std::uint64_t now) -> bool {
            auto* peer=find(from);
            if (!peer) return true;
            if (message.kind==signal::Kind::candidate) {
                auto candidate=ice::parse_candidate(config_.keys,message.payload);
                if (candidate && allowed_outer(candidate->address))
                    if (auto* checks=ice_peer(*peer)) checks->add(*candidate);
                return true;
            }
            if (message.kind!=signal::Kind::offer && message.kind!=signal::Kind::answer) return true;
            if (auto* checks=ice_peer(*peer); checks && !checks->remote(message.payload,message.session)) return true;
            auto server=service_address(config_.keys,message.relay,"rels://");
            if (peer->relay_instance!=server) {
                peer->relay_instance=std::move(server);
                assign_relays();
                wake();
            }
            if (message.kind!=signal::Kind::offer || !signal_) return true;
            if (!send_offer(*peer,signal::Kind::answer)) return false;
            peer->offer_at=now+10*second;
            return true;
        }
        auto advertise(std::uint64_t now) -> void {
            if (!signal_ || !signal_->registered()) return;
            for (auto& peer:peers_) {
                if (now<peer.offer_at || !peer.handle.generation) continue;
                if (!send_offer(peer,signal::Kind::offer)) break;
                peer.offer_at=now+((relay_ready(peer) || peer.path) ? 120 : 5)*second;
            }
        }
        auto retire(Slot slot,std::uint64_t now) noexcept -> void {
            auto& channel=channels_[slot];
            channel.active=false;
            channel.retry=now+second;
            if (slot==management_slot) {
                management_.reset();
                login_.reset();
                channels_[login_slot].active=false;
                notify(login_slot);
                try { set_login_url({}); } catch (...) {}
                withdraw();
                login_local_.reset();
                expires_.reset();
                signal_.reset();
                relay_.reset();
                relay_quic_.reset();
                relay_resolving_=relay_ws_only_=relay_fallback_=false;
                signal_address_.reset();
                relay_address_.reset();
                turn_.reset();
                turn_address_.reset();
                turn_index_.reset();
                for (std::size_t i=foreign_slot;i<channel_count;++i) forget_foreign(i);
                servers_.reset();
                stun_address_.reset();
                stun_peer_.reset();
                mapped_.reset();
                channels_[signal_slot].active=false;
                channels_[relay_slot].active=false;
                channels_[stun_slot].active=false;
                channels_[turn_slot].active=false;
                notify(signal_slot);
                notify(relay_slot);
                notify(stun_slot);
                notify(turn_slot);
            } else if (slot==signal_slot) {
                signal_.reset();
                for (auto& peer:peers_) peer.offer_at=0;
            } else if (slot==relay_slot) {
                relay_.reset();
                relay_quic_.reset();
                relay_resolving_=false;
                relay_ws_only_=false;
                relay_fallback_=false;
                relay_address_.reset();
                ++relay_index_;
                for (auto& peer:peers_) peer.offer_at=0;
                update_paths();
            } else if (slot>=foreign_slot) {
                foreign_relays_[slot-foreign_slot].client.reset();
                update_paths();
            }
        }
        auto fallback_relay(std::uint64_t now) -> void {
            relay_quic_.reset();
            relay_.reset();
            relay_resolving_=false;
            relay_fallback_=false;
            relay_ws_only_=true;
            channels_[relay_slot].active=false;
            channels_[relay_slot].retry=now;
            for (auto& peer:peers_) peer.offer_at=0;
            update_paths();
            notify(relay_slot);
        }
    public:
        Worker(Config& cfg,nx_ip_host_v1 const& ip,nx_mesh_host_v1 const& host,std::uint64_t generation) noexcept
            : config_(cfg),ip_(ip),host_(host),generation_(generation),port_(nullptr,cfg.wireguard.destroy) {}
        ~Worker() {
            stop();
            config_.in_use.clear(std::memory_order_release);
        }
        auto stop() noexcept -> void {
            if (std::exchange(closed_,true)) return;
            if (turn_) {
                try { turn_->close([this](auto const& server,Bytes data){return write_udp(server,data);}); }
                catch (...) {}
            }
            login_.reset();
            try { set_login_url({}); } catch (...) {}
            withdraw();
            for (std::size_t slot=0;slot<channels_.size();++slot) host_.signal(ip_.context,slot);
        }
        auto channel(std::size_t index,std::uint64_t now,nx_mesh_channel& plan) -> int {
            if (index>=channels_.size() || closed_ || failed_) return -1;
            auto& channel=channels_[index];
            plan.deadline_ns=channel.retry>now ? channel.retry : never;
            if (channel.active || now<channel.retry) return 0;
            if (index==stun_slot) {
                if (!stun_address_ || stun_peer_) return 0;
                channel.active=true;
                plan={.generation=++channel.id,.deadline_ns=now+2*second,.flags=NX_MESH_RESOLVE,
                      .host=text(stun_address_->host),.port=stun_address_->port};
                return 1;
            }
            if (index==turn_slot) {
                if (!turn_address_ || turn_ || !network_) return 0;
                channel.active=true;
                plan={.generation=++channel.id,.deadline_ns=now+5*second,.flags=NX_MESH_RESOLVE,
                      .host=text(turn_address_->host),.port=turn_address_->port};
                return 1;
            }
            if (index==login_slot) {
                if (!login_) return 0;
                if (login_->failed(now)) {
                    set_login_url({});
                    notify(management_slot);
                    return 0;
                }
                if (!login_->ready(now)) {
                    if (login_->token().empty()) plan.deadline_ns=login_->deadline();
                    return 0;
                }
                auto const& target=login_->url().endpoint;
                channel.active=true;
                plan={.generation=++channel.id,.deadline_ns=now+10*second,.flags=NX_MESH_TLS,.profile=SIZE_MAX,
                      .host=text(target.host),.server_name=text(target.host),.port=target.port,
                      .output_capacity=16384,.dial_role=dial_roles[management_slot]};
                return 1;
            }
            Address const* selected=nullptr;
            if (index==management_slot) selected=&config_.management;
            else if (index==signal_slot && signal_address_) selected=&*signal_address_;
            else if (index==relay_slot && network_ && servers_ && !servers_->relays.empty()) {
                auto count=servers_->relays.size();
                for (std::size_t i=0;i<count;++i) {
                    auto address=service_address(config_.keys,servers_->relays[relay_index_++%count],"rels://");
                    if (address) { relay_address_=std::move(address); --relay_index_; break; }
                }
                if (relay_address_) selected=&*relay_address_;
            } else if (index>=foreign_slot) {
                auto const& other=foreign_relays_[index-foreign_slot];
                if (other.address) selected=&*other.address;
            }
            if (!selected) return 0;
            channel.active=true;
            ++channel.id;
            if (index==relay_slot && host_.quic && !relay_ws_only_) {
                relay_resolving_=true;
                plan={.generation=channel.id,.deadline_ns=now+5*second,.flags=NX_MESH_RESOLVE,
                      .host=text(selected->host),.port=selected->port};
                return 1;
            }
            auto uses_relay=index==relay_slot || index>=foreign_slot;
            plan={
                .generation=channel.id,.deadline_ns=now+10*second,
                .flags=NX_MESH_TLS | (uses_relay ? NX_MESH_WEBSOCKET : NX_MESH_TLS_H2),
                .profile=index==management_slot ? 0u : std::numeric_limits<std::size_t>::max(),
                .host=text(selected->host),.server_name=text(selected->host),.port=selected->port,
                .output_capacity=uses_relay ? relay::message_limit : 16384,
                .authority=text(selected->authority),.path=uses_relay ? text(relay::path) : nx_option_text{},
                .dial_role=dial_roles[uses_relay ? relay_slot : index],
            };
            return 1;
        }
        auto event(nx_mesh_event& event) -> int {
            if (closed_ || failed_ || event.slot>=channels_.size()) return NX_MESH_CLOSE;
            turn_now_=event.now_ns;
            auto slot=static_cast<Slot>(event.slot);
            auto& channel=channels_[slot];
            if (channel.id!=event.generation) return NX_MESH_CLOSE;
            if (event.kind==NX_MESH_RELEASED) {
                if (slot==login_slot) {
                    channel.active=false;
                    if (login_) {
                        (void)login_->event(event);
                        if (login_->failed(event.now_ns)) set_login_url({});
                        else set_login_url(login_->verification());
                        notify(management_slot);
                    }
                    return NX_MESH_IDLE;
                }
                if (slot==relay_slot && relay_resolving_) {
                    relay_resolving_=false;
                    if (!relay_quic_) fallback_relay(event.now_ns);
                    return NX_MESH_IDLE;
                }
                if (channel.active) retire(slot,event.now_ns);
                return NX_MESH_IDLE;
            }
            if (!channel.active) return NX_MESH_CLOSE;
            if (slot==login_slot) return login_ ? login_->event(event) : NX_MESH_CLOSE;
            if (slot==stun_slot) {
                if (event.kind==NX_MESH_CONNECTED && ice::usable(event.peer) && allowed_outer(event.peer)) {
                    stun_peer_=event.peer;
                    stun_at_=0;
                }
                return NX_MESH_IDLE;
            }
            if (slot==turn_slot) {
                if (event.kind==NX_MESH_CONNECTED && turn_index_ && servers_ &&
                    ice::usable(event.peer) && allowed_outer(event.peer)) {
                    turn_.emplace(config_.keys,event.peer,servers_->turn[*turn_index_]);
                    wake();
                }
                return NX_MESH_IDLE;
            }
            if (event.kind==NX_MESH_CONNECTED) {
                if (slot==management_slot) {
                    management_.emplace(*host_.http,config_.keys,config_.management.authority,
                        management::Metadata{config_.hostname,config_.platform,protocol_version},config_.node_secret,
                        config_.node_public,config_.setup_key,config_.auth->public_key());
                } else if (slot==signal_slot && signal_address_ && servers_) {
                    signal_.emplace(*host_.http,config_.keys,*config_.auth,*signal_address_,config_.node_secret,
                                    config_.node_public,servers_->token,event.now_ns);
                } else if (slot==relay_slot && relay_address_ && servers_) {
                    auto id=relay::peer_id(config_.keys,config_.node_public);
                    if (!id) return NX_MESH_CLOSE;
                    relay_.emplace(*id,*servers_,*config_.auth,relay_address_->host,event.now_ns);
                    if (!relay_->valid()) return NX_MESH_CLOSE;
                    if (relay_resolving_) {
                        if (!ice::usable(event.peer) || !allowed_outer(event.peer)) return NX_MESH_CLOSE;
                        relay_quic_.emplace(*host_.quic,ip_.context,event.peer,*relay_address_,dial_roles[relay_slot]);
                        if (!relay_quic_->valid()) { relay_quic_.reset(); return NX_MESH_CLOSE; }
                        wake();
                        return NX_MESH_IDLE;
                    }
                } else if (slot>=foreign_slot && servers_) {
                    auto& other=foreign_relays_[slot-foreign_slot];
                    auto id=relay::peer_id(config_.keys,config_.node_public);
                    if (!other.address || !id) return NX_MESH_CLOSE;
                    other.client.emplace(*id,*servers_,*config_.auth,other.address->host,event.now_ns);
                    if (!other.client->valid()) return NX_MESH_CLOSE;
                    assign_relays();
                }
            }
            if (slot==management_slot && management_)
                return management_->step(event,[&](Bytes bytes){return accept_update(bytes,true,event.now_ns);},
                    [&](Bytes bytes){return accept_update(bytes,false,event.now_ns);},
                    [&]{login_required();},[&](Bytes bytes){return start_login(bytes,event.now_ns);},
                    [&]() -> std::optional<std::string_view> {
                        if (!login_ || login_->failed(event.now_ns)) return std::nullopt;
                        return login_->token();
                    },[&]{notify(slot);});
            if (slot==signal_slot && signal_)
                return signal_->event(event,[&](Key const& key){return find(key)!=nullptr;},
                    [&](Key const& key,signal::Message const& message){return signal_message(key,message,event.now_ns);},
                    [&]{wake();},[&]{notify(slot);});
            auto* client=slot==relay_slot && relay_ ? &*relay_ : nullptr;
            if (slot>=foreign_slot) {
                auto& other=foreign_relays_[slot-foreign_slot].client;
                if (other) client=&*other;
            }
            if (client) {
                bool ready=client->ready(),paths=false;
                auto result=client->event(event,[&](auto const& id,Bytes wire){return read_relay(slot,id,wire,event.now_ns);},
                    [&](bool changed){paths|=changed;wake();},[&]{notify(slot);});
                if (!ready && slot==relay_slot && client->ready()) {
                    assign_relays();
                    for (auto& peer:peers_) peer.offer_at=0;
                } else if (paths) update_paths();
                return result;
            }
            return NX_MESH_CLOSE;
        }
        auto protect(std::span<nx_socket_address const> addresses) -> int {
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
        auto send(std::size_t exit,std::uint64_t revision,std::span<nx_ip_packet const> packets,std::uint64_t now) -> int {
            if (closed_ || failed_ || !revision_ || revision_!=revision || !authorized()) return 0;
            std::size_t count=0;
            auto* view=exit && exit<=exits_.size() ? &exits_[exit-1] : nullptr;
            if (exit && (!view || !view->generation)) return static_cast<int>(packets.size());
            for (auto const& packet:packets) {
                if (!packet.data || !packet.length) return -1;
                auto flow=packet_flow(config_.wireguard,{packet.data,packet.length});
                if (flow && local(flow->ip(true))) {
                    auto target=view ? *view : config_.wireguard.route_peer(port_.get(),flow->family,flow->destination.data(),
                                                                           flow->family==4 ? 4 : 16);
                    if (auto* peer=get(target); peer && (relay_ready(*peer) || peer->path)) {
                        nx_wg_handle selected{};
                        int result=config_.wireguard.enqueue_ip(port_.get(),view,packet.data,packet.length,now,&selected);
                        if (!result) break;
                        if (result>0) {
                            if (!replies_) replies_=std::make_unique<Replies>();
                            replies_->remember(*flow,selected,now);
                            wake();
                        }
                    }
                }
                ++count;
            }
            return static_cast<int>(count);
        }
        auto poll(std::uint64_t now,std::uint64_t wall,std::uint64_t& next) -> int {
            if (closed_ || failed_) return -1;
            next=never;
            if (revision_ && !authorized()) {
                login_required();
                retire(management_slot,now);
                notify(management_slot);
                return 0;
            }
            if (expires_) {
                auto remaining=std::chrono::duration_cast<std::chrono::nanoseconds>(
                    *expires_-std::chrono::system_clock::now()).count();
                next=now+static_cast<std::uint64_t>(std::max<std::int64_t>(remaining,0));
            }
            advertise(now);
            if (!port_) return 0;
            if (!apply_dns_routes(now)) return -1;
            next=std::min(next,dns_expiry_);
            turn_now_=now;
            if (turn_) {
                turn_->tick(now,[this](auto const& server,Bytes data){return write_udp(server,data);});
                if (turn_->changed()) for (auto& peer:peers_) peer.offer_at=0;
                next=std::min(next,turn_->deadline(now));
            }
            if (stun_peer_ && now>=stun_at_ && allowed_outer(*stun_peer_)) {
                stun_at_=now+15*second;
                if (config_.keys.host->secure_random(stun_id_.data(),stun_id_.size())==0) {
                    auto request=ice::stun::encode_request(stun_id_,"nexus");
                    if (write_udp(*stun_peer_,request)>0) stun_until_=now+2*second;
                }
            }
            if (stun_peer_) next=std::min(next,stun_at_);
            bool paths_changed=false;
            if (!stage_underlay_.empty()) {
                (void)protect(stage_underlay_);
                stage_underlay_.clear();
            }
            for (auto& peer:peers_) if (peer.ice) {
                peer.ice->tick(now,turn_ && turn_->address().has_value(),
                    [this,now](auto const& target,Bytes data){return write_ice(target,data,now);});
                next=std::min(next,peer.ice->deadline());
                if (!peer.handle.generation) continue;
                auto path=peer.ice->selected();
                if (path && !allowed_outer(path->address)) path.reset();
                if (path && !path->via_turn) {
                    auto const& address=path->address;
                    if ((ip_.flags&NX_IP_SYSTEM) && peer.path!=path && protect(std::span(&address,1))) path.reset();
                    else if (host_.reachable && host_.reachable(ip_.context,&address.ip)!=1) path.reset();
                }
                if (path==peer.path) continue;
                auto* direct=path && !path->via_turn ? &path->address : nullptr;
                if (!config_.wireguard.change_peer_path(port_.get(),peer.handle,direct,!direct))
                    return -1;
                peer.path=path;
                paths_changed=true;
            }
            if (paths_changed) update_paths();
            if (signal_ && signal_->registered())
                for (auto const& peer:peers_)
                    if (peer.handle.generation) next=std::min(next,peer.offer_at);
            nx_wg_progress progress{};
            if (!config_.wireguard.poll(port_.get(),now,wall,&progress) || failed_) return -1;
            if (!stage_underlay_.empty()) next=std::min<std::uint64_t>(next,now+1'000'000);
            for (auto const& packet:turn_input_)
                if (!config_.wireguard.receive_relay(port_.get(),packet.sender.data(),packet.wire.data(),packet.wire.size(),now))
                    return -1;
            turn_input_.clear();
            next=std::min(next,progress.next_poll);
            if (relay_quic_ && relay_) {
                std::uint32_t delay=UINT32_MAX;
                auto send=[&](auto const& target,Bytes wire){return write_udp(target,wire);};
                auto receive=[&](auto const& id,Bytes wire){return read_relay(relay_slot,id,wire,now);};
                bool ready=relay_->ready(),paths=false;
                auto changed=[&](bool value){paths|=value;wake();};
                if (relay_fallback_ || !relay_quic_->poll(*relay_,now,delay,send,receive,changed))
                    fallback_relay(now);
                else {
                    if (!ready && relay_->ready()) {
                        assign_relays();
                        for (auto& peer:peers_) peer.offer_at=0;
                    } else if (paths) update_paths();
                    if (delay!=UINT32_MAX) next=std::min<std::uint64_t>(next,now+delay*1'000'000ull);
                }
            }
            for (unsigned i=0;i<64;++i) {
                if (!input_) {
                    input_.emplace();
                    if (!config_.wireguard.take_packet(port_.get(),&*input_)) { input_.reset(); break; }
                }
                auto& data=*input_;
                if (config_.wireguard.valid_output(port_.get(),&data) && data.size<=sizeof(data.bytes)) {
                    auto flow=packet_flow(config_.wireguard,{data.bytes,data.size});
                    if (flow && source_allowed(data.peer,*flow,now)) {
                        nx_ip_packet packet{data.bytes,data.size,flow->family};
                        auto emitted=ip_.emit_ip(ip_.context,generation_,revision_,&packet,1);
                        if (emitted<0) return -1;
                        if (!emitted) { next=std::min<std::uint64_t>(next,now+1'000'000); break; }
                    }
                }
                input_.reset();
            }
            bool paused=progress.read_paused || input_.has_value();
            if (std::exchange(paused_,paused)!=paused) host_.pause_udp(ip_.context,paused);
            return 0;
        }
    };

    auto descriptor() noexcept -> nx_protocol_v4 const*;
    auto prepare(nx_key_services_v1 const* keys,nx_options_v1 const* options,std::uint32_t flags) noexcept -> void* {
        try {
            if (!nx_key_services_valid(keys) || !nx_options_valid(options) ||
                keys->host->size<offsetof(nx_host_v1,dependency)+sizeof(keys->host->dependency) || !keys->host->dependency ||
                flags&~(NX_IP_SYSTEM|NX_IP_DETOUR)) return nullptr;
            auto* signing=nx_key_signing(keys);
            auto* dependency=keys->host->dependency(descriptor(),"wireguard",NX_ENDPOINT);
            auto* wg=static_cast<nx_wireguard_port_v1 const*>(
                nx_protocol_extension(dependency,NX_WIREGUARD_EXTENSION,NX_WIREGUARD_PORT_ABI));
            auto* batch=static_cast<nx_wireguard_batch_v1 const*>(
                nx_protocol_extension(dependency,NX_WIREGUARD_BATCH_EXTENSION,NX_WIREGUARD_BATCH_ABI));
            if (!signing || !nx_wireguard_valid(wg)) return nullptr;
            std::unique_ptr<Config> cfg(new Config{*keys,*wg,nx_wireguard_batch_valid(batch) ? batch : nullptr,*signing});
            return cfg->read(*options) ? cfg.release() : nullptr;
        } catch (...) { return nullptr; }
    }
    auto create(void* configuration,nx_ip_host_v1 const* ip,std::uint64_t generation) noexcept -> void* {
        auto& cfg=*static_cast<Config*>(configuration);
        if (!cfg.identified || !ip || !ip->extensions || !generation) return nullptr;
        nx_mesh_host_v1 const* host=nullptr;
        for (auto const& ext:std::span(ip->extensions,ip->extension_count))
            if (ext.name && std::string_view(ext.name)==NX_MESH_HOST_EXTENSION)
                host=static_cast<nx_mesh_host_v1 const*>(ext.table);
        if (!host || host->version!=NX_MESH_HOST_ABI || host->size<sizeof(*host) ||
            (host->capabilities&(NX_MESH_HOST_TLS_H2|NX_MESH_HOST_WEBSOCKET))!=(NX_MESH_HOST_TLS_H2|NX_MESH_HOST_WEBSOCKET) ||
            !host->http || host->http->version!=NX_MESH_HTTP_ABI || host->http->size<sizeof(*host->http) ||
            !host->send_udp || !host->receive_udp || !host->pause_udp || !host->signal || !host->metadata_changed ||
            !host->json || !host->http->reply || !host->http->discard || !host->http->parse ||
            (host->quic && (host->quic->version!=NX_MESH_QUIC_ABI || host->quic->size<sizeof(*host->quic) ||
                            !host->quic->create || !host->quic->step || !host->quic->close)) ||
            cfg.in_use.test_and_set(std::memory_order_acquire)) return nullptr;
        auto* worker=new (std::nothrow) Worker(cfg,*ip,*host,generation);
        if (!worker) cfg.in_use.clear(std::memory_order_release);
        return worker;
    }
    auto descriptor() noexcept -> nx_protocol_v4 const* {
        static constexpr nx_ip_port_v1 ip{
            .version=NX_IP_PORT_ABI,.size=sizeof(nx_ip_port_v1),.prepare=prepare,.create=create,
            .stop=[](void* value) noexcept { static_cast<Worker*>(value)->stop(); },
            .destroy=[](void* value) noexcept { delete static_cast<Worker*>(value); },
            .send_ip=[](void* value,std::uint64_t revision,nx_ip_packet const* packets,std::size_t count,std::uint64_t now) noexcept {
                try { return static_cast<Worker*>(value)->send(0,revision,{packets,count},now); }
                catch (...) { return -1; }
            },
            .poll=[](void* value,std::uint64_t now,std::uint64_t wall,std::uint64_t* next) noexcept {
                try { return static_cast<Worker*>(value)->poll(now,wall,*next); }
                catch (...) { return -1; }
            },
        };
        static constexpr nx_mesh_v2 mesh{
            .version=NX_MESH_PORT_ABI,.size=sizeof(nx_mesh_v2),
            .identify=[](void* value,nx_mesh_identity const* id) noexcept -> int {
                try {return static_cast<Config*>(value)->identify(*id) ? 0 : -1;}
                catch (...) {return -1;}
            },
            .profile_count=[](void*) noexcept -> std::size_t { return 1; },
            .server_name=[](void* value,std::size_t index) noexcept {
                return index ? nx_option_text{} : text(static_cast<Config*>(value)->management.host);
            },
            .channel_count=channel_count,
            .channel=[](void* value,std::size_t slot,std::uint64_t now,nx_mesh_channel* plan) noexcept {
                try { return static_cast<Worker*>(value)->channel(slot,now,*plan); }
                catch (...) { return -1; }
            },
            .event=[](void* value,nx_mesh_event* event) noexcept {
                try { return static_cast<Worker*>(value)->event(*event); }
                catch (...) { return NX_MESH_CLOSE; }
            },
            .protect=[](void* value,nx_socket_address const* addresses,std::size_t count) noexcept {
                try { return static_cast<Worker*>(value)->protect({addresses,count}); }
                catch (...) { return -1; }
            },
            .send_view=[](void* value,std::size_t index,std::uint64_t revision,nx_ip_packet const* packets,
                          std::size_t count,std::uint64_t now) noexcept {
                try { return static_cast<Worker*>(value)->send(index,revision,{packets,count},now); }
                catch (...) { return -1; }
            },
            .query=[](void* value,nx_option_text name,std::uint16_t type,std::uint32_t flags,std::uint32_t* ttl,
                       nx_mesh_emit emit,void* context) noexcept {
                try { return dns_query(*static_cast<Config*>(value),name,type,flags,*ttl,emit,context); }
                catch (...) { return 0; }
            },
            .metadata=[](void* value,nx_mesh_emit emit,void* context) noexcept {
                try { dns_metadata(*static_cast<Config*>(value),emit,context); } catch (...) {}
            },
            .status=[](void* value,nx_mesh_status* status,nx_mesh_emit emit,void* context) noexcept {
                auto& cfg=*static_cast<Config*>(value);
                *status={};
                try {
                    {
                        std::lock_guard lock(cfg.status_lock);
                        status->connected=cfg.registered;
                        status->needs_login=cfg.needs_login;
                        if (emit && !cfg.login_url.empty()) emit_dns(emit,context,NX_MESH_LOGIN_URL,cfg.login_url);
                    }
                    if (emit) emit_dns(emit,context,NX_MESH_DEFAULT_CONTROL_URL,default_management);
                } catch (...) {}
            },
            .known_key=[](void* value,nx_key_view key) noexcept -> int {
                if (!key.data || key.size!=32) return 0;
                Key query;
                std::copy_n(key.data,query.size(),query.begin());
                auto& cfg=*static_cast<Config*>(value);
                std::lock_guard lock(cfg.status_lock);
                return std::ranges::binary_search(cfg.known,query);
            },
        };
        static constexpr nx_mesh_activity_v1 activity{
            NX_MESH_ACTIVITY_ABI,sizeof(nx_mesh_activity_v1),[](void const*) noexcept -> int {return 0;}};
        static constexpr nx_mesh_paths_v1 paths{
            NX_MESH_PATHS_ABI,sizeof(nx_mesh_paths_v1),[](void const* value,nx_mesh_path_counts* out) noexcept {
                auto& cfg=*const_cast<Config*>(static_cast<Config const*>(value));
                std::lock_guard lock(cfg.status_lock);
                *out=cfg.paths;
            }};
        static constexpr nx_mesh_dial_roles_v1 roles{
            NX_MESH_DIAL_ROLES_ABI,sizeof(nx_mesh_dial_roles_v1),dial_roles,std::size(dial_roles)};
        static constexpr nx_mesh_dns_routes_v1 dns_routes{
            .version=NX_MESH_DNS_ROUTES_ABI,.size=sizeof(nx_mesh_dns_routes_v1),
            .match=[](void* value,nx_option_text name) noexcept -> std::uint64_t {
                auto& config=*static_cast<Config*>(value);
                try {
                    auto normalized=domain(view(name));
                    if (!normalized) return 0;
                    std::lock_guard lock(config.status_lock);
                    return config.routes_name(*normalized) ? config.route_policy : 0;
                } catch (...) { return 0; }
            },
            .submit=[](void* value,std::uint64_t policy,nx_option_text name,
                       nx_mesh_dns_route_answer const* answers,std::size_t count) noexcept -> std::uint64_t {
                auto& config=*static_cast<Config*>(value);
                try {
                    if (!answers || !count || count>64) return 0;
                    auto normalized=domain(view(name));
                    if (!normalized) return 0;
                    std::lock_guard lock(config.status_lock);
                    if (config.route_requests.size()==32 || !config.next_route_ticket ||
                        policy!=config.route_policy || !config.routes_name(*normalized)) return 0;
                    auto ticket=config.next_route_ticket++;
                    config.route_requests.emplace(ticket,DnsRouteRequest{std::move(*normalized),{answers,answers+count}});
                    config.route_pending.store(true,std::memory_order_release);
                    return ticket;
                } catch (...) { return 0; }
            },
            .result=[](void* value,std::uint64_t ticket) noexcept -> int {
                auto& config=*static_cast<Config*>(value);
                std::lock_guard lock(config.status_lock);
                auto request=config.route_requests.find(ticket);
                return request==config.route_requests.end() ? -1 : request->second.status;
            },
            .release=[](void* value,std::uint64_t ticket) noexcept {
                auto& config=*static_cast<Config*>(value);
                std::lock_guard lock(config.status_lock);
                config.route_requests.erase(ticket);
            },
        };
        static constexpr nx_extension extensions[]{
            {NX_IP_EXTENSION,&ip},{NX_MESH_EXTENSION,&mesh},{NX_MESH_ACTIVITY_EXTENSION,&activity},
            {NX_MESH_PATHS_EXTENSION,&paths},{NX_MESH_DIAL_ROLES_EXTENSION,&roles},{NX_MESH_DNS_ROUTES_EXTENSION,&dns_routes},
        };
        static constexpr nx_requirement dependencies[]{{"wireguard",NX_ENDPOINT}};
        static constexpr nx_protocol_v4 api{
            .version=NX_PROTOCOL_ABI,.size=sizeof(nx_protocol_v4),.capabilities=NX_ENDPOINT,
            .release=[](void* value) noexcept { delete static_cast<Config*>(value); },
            .extensions=extensions,.extension_count=std::size(extensions),.name="netbird",
            .requires_modules=dependencies,.requirement_count=std::size(dependencies),
        };
        return &api;
    }
}
NX_PLUGIN_ENTRY(netbird) { return netbird::descriptor(); }
