module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
export module plugin.netbird.routes;
import std;
import plugin.netbird.config;
import plugin.netbird.network_map;
import plugin.netbird.protocol;

export namespace netbird {
    struct PeerRoutes {
        Key key;
        std::vector<Prefix> allowed;
        std::vector<Prefix> routes;
    };
    struct RoutePlan {
        std::vector<PeerRoutes> peers;
        std::vector<nx_ip_prefix> addresses;
        std::vector<nx_ip_route> routes;
        std::vector<std::optional<Key>> views;
        std::uint16_t mtu;
        std::uint32_t flags=0;
    };
    struct DomainRoute {
        std::string pattern,id;
        Key owner;
        std::uint32_t metric;
        bool keep;
        auto operator==(DomainRoute const&) const -> bool = default;
    };
    struct LearnedRoute {
        std::string name;
        Prefix prefix;
        std::uint64_t expires;
    };
    inline auto domain_routes(NetworkMap const& map,Config const& config) -> std::vector<DomainRoute> {
        std::vector<DomainRoute> routes;
        if (!config.accept_routes) return routes;
        for (auto const& rule:map.routes) {
            if (rule.skip || !std::ranges::contains(map.peers, rule.peer, [](Remote const& peer) -> auto const& { return peer.key; })) continue;
            for (auto const& pattern:rule.domains)
                routes.push_back({pattern,rule.id,rule.peer,rule.metric,rule.keep});
        }
        auto rank=[](DomainRoute const& route) {
            auto wildcard=route.pattern.starts_with("*.");
            return std::tuple(253-(route.pattern.size()-(wildcard ? 2u : 0u)),wildcard,route.metric,route.id,route.owner);
        };
        std::ranges::sort(routes,std::less<>{},rank);
        return routes;
    }
    inline auto domain_owner(std::span<DomainRoute const> routes,std::string_view name) noexcept -> DomainRoute const* {
        auto found=std::ranges::find_if(routes,[&](auto const& route) {
            std::string_view pattern=route.pattern;
            return pattern.starts_with("*.") ? match_domain(name,pattern.substr(2)) : name==pattern;
        });
        return found==routes.end() ? nullptr : &*found;
    }
    inline auto select(NetworkMap const& map,std::string_view name) -> std::optional<Key> {
        if (auto key=parse_key(name)) {
            if (std::ranges::contains(map.peers, *key, [](Remote const& peer) -> auto const& { return peer.key; })) return key;
            return {};
        }
        auto domain_name=domain(name);
        if (!domain_name) return {};
        std::optional<Key> key;
        for (auto const& peer:map.peers) {
            if (peer.name!=*domain_name) continue;
            if (key) return {};
            key=peer.key;
        }
        return key;
    }
    inline auto plan(NetworkMap const& map,Config const& cfg,std::span<DomainRoute const> policies,
                     std::span<LearnedRoute const> learned) -> std::optional<RoutePlan> {
        if (map.local.addresses.empty()) return {};
        RoutePlan result{};
        result.mtu=map.local.mtu ? std::min(cfg.mtu,map.local.mtu) : cfg.mtu;
        if (result.mtu<1280) return {};
        for (auto const& addr:map.local.addresses) result.addresses.push_back({to_address(addr),addr.bits});
        auto preferred=cfg.exit_node.empty() ? std::optional<Key>{} : select(map,cfg.exit_node);
        for (auto const& name:cfg.exit_names) result.views.push_back(select(map,name));
        std::set<Key> present;
        using PrefixKey=std::tuple<std::uint8_t,std::uint8_t,std::array<std::uint8_t,16>>;
        auto prefix_key=[](Prefix const& prefix) -> PrefixKey {
            return {prefix.family,prefix.bits,std::to_array(prefix.address)};
        };
        std::map<PrefixKey,std::size_t> owners;
        result.peers.reserve(map.peers.size());
        for (auto const& peer:map.peers) {
            if (peer.key==cfg.node_public || !present.emplace(peer.key).second) return {};
            auto index=result.peers.size();
            auto& entry=result.peers.emplace_back(PeerRoutes{.key=peer.key});
            for (auto const& prefix:peer.allowed) {
                if (!prefix.bits && (!preferred || *preferred!=peer.key) &&
                    !std::ranges::contains(result.views,std::optional(peer.key))) continue;
                entry.allowed.push_back(prefix);
                bool direct=prefix.bits==(prefix.family==4 ? 32 : 128);
                if ((!prefix.bits && preferred==peer.key) || direct || (prefix.bits && cfg.accept_routes)) {
                    auto [owner,inserted]=owners.try_emplace(prefix_key(prefix),index);
                    if (!inserted) {
                        if (direct && owner->second!=index) return {};
                        if (peer.key<result.peers[owner->second].key) owner->second=index;
                    }
                }
            }
        }
        if (cfg.accept_routes) {
            struct Selection { Route const* route; std::size_t peer; };
            std::map<PrefixKey,Selection> candidates;
            for (auto const& route:map.routes) {
                if (!route.network || route.skip || route.peer==cfg.node_public || !present.contains(route.peer)) continue;
                if (!route.network->bits && preferred!=route.peer) continue;
                auto index=static_cast<std::size_t>(std::ranges::find(result.peers,route.peer,&PeerRoutes::key)-result.peers.begin());
                auto key=prefix_key(*route.network);
                auto [it,inserted]=candidates.try_emplace(key,Selection{&route,index});
                if (!inserted && std::tie(route.metric,route.id,route.peer)<
                    std::tie(it->second.route->metric,it->second.route->id,it->second.route->peer))
                    it->second={&route,index};
            }
            for (auto const& [key,candidate]:candidates) {
                auto& entry=result.peers[candidate.peer];
                auto const& prefix=*candidate.route->network;
                auto owner=owners.find(key);
                if (owner!=owners.end() && owner->second!=candidate.peer &&
                    prefix.bits==(prefix.family==4 ? 32 : 128)) continue;
                if (!std::ranges::any_of(entry.allowed,[&](auto const& p){return same_prefix(p,prefix);})) {
                    if (entry.allowed.size()>=64) return {};
                    entry.allowed.push_back(prefix);
                }
                owners.insert_or_assign(key,candidate.peer);
            }
        }
        std::map<PrefixKey,std::pair<DomainRoute const*,std::size_t>> new_routes;
        for (auto const& learned_route:learned) {
            auto const& prefix=learned_route.prefix;
            if (!std::ranges::contains(map.local.addresses, prefix.family, [](Prefix const& address) { return address.family; })) continue;
            auto key=prefix_key(prefix);
            if (owners.contains(key)) continue;
            auto* policy=domain_owner(policies,learned_route.name);
            if (!policy) continue;
            auto peer=std::ranges::find(result.peers,policy->owner,&PeerRoutes::key);
            if (peer==result.peers.end()) continue;
            auto slot=static_cast<std::size_t>(peer-result.peers.begin());
            auto [it,inserted]=new_routes.try_emplace(key,policy,slot);
            if (!inserted && policy<it->second.first) it->second={policy,slot};
        }
        for (auto const& [key,route]:new_routes) {
            auto const& [family,bits,bytes]=key;
            auto index=route.second;
            auto& entry=result.peers[index];
            Prefix prefix{.family=family,.bits=bits};
            std::ranges::copy(bytes,prefix.address);
            if (!std::ranges::any_of(entry.allowed,[&](auto const& existing){return same_prefix(existing,prefix);}))
                entry.allowed.push_back(prefix);
            owners.emplace(key,index);
        }
        for (auto const& [key,owner]:owners) {
            auto const& [family,bits,bytes]=key;
            Prefix route{.family=family,.bits=bits};
            std::ranges::copy(bytes,route.address);
            result.peers[owner].routes.push_back(route);
            if (bits) result.routes.push_back({{to_address(route),bits}});
            else result.flags|=family==4 ? NX_IP_DEFAULT_V4 : NX_IP_DEFAULT_V6;
        }
        for (auto& view:result.views) {
            if (!view) continue;
            auto entry=std::ranges::find(result.peers,*view,&PeerRoutes::key);
            if (entry==result.peers.end() ||
                std::ranges::none_of(entry->allowed,[](auto const& prefix){return !prefix.bits;})) view.reset();
        }
        for (auto& peer:result.peers) std::ranges::sort(peer.allowed,std::less<>{},prefix_key);
        std::ranges::sort(result.peers,std::less<>{},&PeerRoutes::key);
        return result;
    }

    class OuterFilter {
        using Address=std::array<std::uint8_t,16>;
        struct Range { Address first,last; };
        std::array<std::vector<Range>,2> blocked_;
    public:
        auto assign(RoutePlan const& plan) -> void {
            std::array<std::vector<Range>,2> next;
            auto insert=[&](nx_ip_address const& address,unsigned bits) {
                auto length=address.family==4 ? 4u : 16u;
                auto first=std::to_array(address.bytes);
                auto last=first;
                for (unsigned i=0;i<length;++i) {
                    auto width=std::min(bits,8u);
                    last[i]|=static_cast<std::uint8_t>(0xffu>>width);
                    bits-=width;
                }
                next[address.family==4 ? 0 : 1].push_back({first,last});
            };
            for (auto const& address:plan.addresses)
                insert(address.address,address.address.family==4 ? 32 : 128);
            for (auto const& route:plan.routes) insert(route.start.address,route.start.prefix);
            for (auto& ranges:next) {
                std::ranges::sort(ranges,std::less<>{},&Range::first);
                std::size_t merged=0;
                for (auto const& range:ranges) {
                    if (merged && range.first<=ranges[merged-1].last)
                        ranges[merged-1].last=std::max(range.last,ranges[merged-1].last);
                    else ranges[merged++]=range;
                }
                ranges.resize(merged);
            }
            blocked_=std::move(next);
        }
        auto permits(nx_socket_address const& peer) const noexcept -> bool {
            if (peer.scope_id || (peer.ip.family!=4 && peer.ip.family!=6)) return false;
            auto const& ranges=blocked_[peer.ip.family==4 ? 0 : 1];
            auto address=std::to_array(peer.ip.bytes);
            auto next=std::ranges::upper_bound(ranges,address,std::less<>{},&Range::first);
            return next==ranges.begin() || address>std::prev(next)->last;
        }
    };

    struct Flow {
        std::uint8_t family{},protocol{};
        std::array<std::uint8_t,16> source{},destination{};
        std::uint16_t sport{},dport{};
        auto operator==(Flow const&) const -> bool = default;
        auto reverse() const noexcept -> Flow { return {family,protocol,destination,source,dport,sport}; }
        auto ip(bool src) const noexcept -> nx_ip_address {
            nx_ip_address out{.family=family};
            std::ranges::copy(src ? source : destination,out.bytes);
            return out;
        }
    };
    inline auto packet_flow(nx_wireguard_port_v1 const& api,Bytes bytes) noexcept -> std::optional<Flow> {
        Flow flow;
        if (bytes.empty() || api.inner(bytes.data(),bytes.size(),flow.source.data(),flow.destination.data())!=bytes.size()) return {};
        flow.family=bytes[0]>>4;
        auto v4=flow.family==4;
        if ((v4 && ((bytes[0]&15)!=5 || (bytes[6]&0x3f) || bytes[7])) ||
            (!v4 && flow.family!=6)) return {};
        flow.protocol=bytes[v4 ? 9 : 6];
        auto data=bytes.subspan(v4 ? 20 : 40);
        if (flow.protocol!=6 && flow.protocol!=17) return {};
        if (data.size()<(flow.protocol==6 ? 20 : 8)) return {};
        flow.sport=static_cast<std::uint16_t>(read_be(data.first(2)));
        flow.dport=static_cast<std::uint16_t>(read_be(data.subspan(2,2)));
        if (!flow.sport || !flow.dport) return {};
        return flow;
    }
    inline auto permits(std::span<Rule const> rules,Flow const& flow,bool inbound) noexcept -> bool {
        auto source=flow.ip(true),destination=flow.ip(false);
        bool accepted=false;
        for (auto const& rule:rules) {
            if (rule.inbound!=inbound || (rule.protocol && rule.protocol!=flow.protocol) ||
                flow.dport<rule.first || flow.dport>rule.last ||
                (rule.destination && !prefix_contains(*rule.destination,destination)) ||
                !std::ranges::any_of(rule.sources,[&](auto const& range){return prefix_contains(range,source);})) continue;
            if (rule.deny) return false;
            accepted=true;
        }
        return accepted;
    }

    // Exact reverse tuple and the selected WireGuard handle gate replies.
    // The fixed table can evict earlier flows under load without granting
    // traffic access to a flow selected through another peer.
    class Replies {
        struct Slot {
            Flow flow;
            nx_wg_handle peer{};
            std::uint64_t expires{};
        };
        std::array<Slot,4096> slots_{};
        static auto index(Flow const& flow) noexcept -> std::size_t {
            std::size_t hash=flow.protocol*65537u+flow.sport;
            hash=hash*65537u+flow.dport;
            auto mix=[&](auto const& ip) {
                for (std::size_t i=0;i<(flow.family==4 ? 4u : 16u);++i) hash=(hash^ip[i])*16777619u;
            };
            mix(flow.source);
            mix(flow.destination);
            return hash%4096;
        }
    public:
        auto remember(Flow const& flow,nx_wg_handle peer,std::uint64_t now) noexcept -> void {
            auto at=index(flow);
            for (std::size_t i=0;i<4;++i) {
                auto& slot=slots_[(at+i)%slots_.size()];
                if (slot.expires<=now || slot.flow==flow || i==3) {
                    slot={flow,peer,now+180'000'000'000};
                    return;
                }
            }
        }
        auto allows(Flow const& flow,nx_wg_handle peer,std::uint64_t now) const noexcept -> bool {
            auto reversed=flow.reverse();
            auto at=index(reversed);
            for (std::size_t i=0;i<4;++i) {
                auto const& slot=slots_[(at+i)%slots_.size()];
                if (slot.expires>now && slot.peer.slot==peer.slot && slot.peer.generation==peer.generation &&
                    slot.flow==reversed) return true;
            }
            return false;
        }
        auto clear() noexcept -> void { std::ranges::fill(slots_,Slot{}); }
    };
}
