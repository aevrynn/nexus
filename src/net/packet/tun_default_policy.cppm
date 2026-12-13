export module packet.tun_default_policy;
import std;
import containers.inplace_vector;
import containers.flat_hash_map;
import containers.flat_hash_set;
import platform.netlink_abi;
import platform.netlink_codec;
import platform.netlink_socket;
import platform.netlink_watch;
import platform.routing_rule;
import platform.socket_options;
import platform.ipv4_reverse_path;
import packet.tun_network;
import packet.tun_network_types;
import packet.tun_network_records;
import packet.tun_network_requests;
import packet.tun_network_view;
export namespace packet {
    namespace tun_policy_detail {
        namespace a=platform::netlink_abi; namespace n=platform::netlink; namespace r=platform::routing; namespace t=tun_network_detail;
        using Clock=std::chrono::steady_clock; inline constexpr std::uint8_t kRtnThrow=8; inline constexpr std::size_t kInlineRuleExcludeCap=64;
        template<class Record> struct Entry {Record value;bool attempted=false,owned=false;};
        template<class T,std::size_t InlineN> class SmallList {
            containers::inplace_vector<T,InlineN> head_; std::vector<T> tail_;
        public:
            [[nodiscard]] auto size() const noexcept -> std::size_t { return head_.size()+tail_.size(); }
            auto operator[](std::size_t i) noexcept -> T& { return i<head_.size() ? head_[i] : tail_[i-head_.size()]; }
            auto push_back(T value) -> void { if (tail_.empty() && head_.size()<InlineN) head_.push_back(std::move(value)); else tail_.push_back(std::move(value)); }
            auto reserve_extra(std::size_t n) -> void { tail_.reserve(tail_.size() + n); }
            auto sort_head(auto&& cmp) -> void { if (tail_.empty()) std::ranges::sort(head_,cmp); }
            auto for_each(auto&& fn) -> void { for (auto& v:head_) fn(v); for (auto& v:tail_) fn(v); }
            auto for_each(auto&& fn) const -> void { for (auto const& v:head_) fn(v); for (auto const& v:tail_) fn(v); }
            auto for_each_reverse(auto&& fn) -> void { for (auto it=tail_.rbegin();it!=tail_.rend();++it) fn(*it); for (auto it=head_.rbegin();it!=head_.rend();++it) fn(*it); }
            auto any_of(auto&& pred) const -> bool { return std::ranges::any_of(head_,pred) || std::ranges::any_of(tail_,pred); }
            auto erase_if(auto&& pred) -> void {
                std::size_t w=0; for (std::size_t i=0;i<head_.size();++i) if (!pred(head_[i])) { if (w!=i) head_[w]=std::move(head_[i]); ++w; }
                while (head_.size()>w) head_.pop_back(); std::erase_if(tail_,pred);
            }
        };
        struct AddrHash { auto operator()(TunAddress const& v) const noexcept -> std::size_t { std::size_t h=(std::size_t(v.family)<<8)^v.prefix; for (auto b:v.bytes) h=(h^b)*1099511628211ull; return h; } };
        struct RouteKey { TunAddress destination{}; std::uint32_t table=0,priority=0,index=0; auto operator==(RouteKey const&) const -> bool = default; };
        struct RouteKeyHash { auto operator()(RouteKey const& k) const noexcept -> std::size_t { return AddrHash{}(k.destination)^(std::size_t(k.table)*2654435761ull)^(std::size_t(k.priority)<<16)^k.index; } };
        inline auto route_key(t::GatewayRouteRecord const& v) noexcept -> RouteKey { return {v.destination,v.table,v.priority,v.index}; }
        inline auto same_key(t::GatewayRouteRecord const& l,t::GatewayRouteRecord const& r) noexcept -> bool { return route_key(l)==route_key(r); }
        inline auto same_key(r::Rule const& l,r::Rule const& r) noexcept -> bool {return r::same_selector(l,r);}
        inline auto valid_ifname(std::array<char,16> const& name) noexcept -> bool { auto nul=std::ranges::find(name,'\0'); return name[0]!='\0' && nul!=name.end() && std::ranges::all_of(std::span(name).subspan(static_cast<std::size_t>(nul-name.begin())),[](char c){return c=='\0';}); }
        inline auto valid_policy_prefix(TunAddress const& p,bool allow_default) noexcept -> bool { return (allow_default && !p.prefix) ? ((p.family==4 || p.family==6) && std::ranges::all_of(p.bytes,[](auto b){return b==0;})) : (p.prefix && t::valid(p,true)); }
        inline auto cidr_covers(TunAddress const& o,TunAddress const& i) noexcept -> bool {
            if (o.family!=i.family || o.prefix>i.prefix) return false;
            std::size_t n=o.prefix/8u, rem=o.prefix%8u; for (std::size_t k=0;k<n;++k) if (o.bytes[k]!=i.bytes[k]) return false;
            return !rem || ((o.bytes[n]^i.bytes[n])&static_cast<std::uint8_t>(0xffu<<(8u-rem)))==0;
        }
        struct PrefixIndex {
            std::array<std::vector<TunAddress>,2> by_fam;
            explicit PrefixIndex(std::span<TunAddress const> prefixes) {
                for (auto const& p : prefixes) if (p.family==4 || p.family==6) by_fam[p.family==4?0:1].push_back(p);
                for (auto& v : by_fam) {
                    std::ranges::sort(v,[](auto const& a,auto const& b){ return a.bytes<b.bytes || (a.bytes==b.bytes && a.prefix<b.prefix); });
                    std::size_t w=0; for (auto const& p : v) if (!w || !cidr_covers(v[w-1],p)) v[w++]=p;
                    v.resize(w);
                }
            }
            [[nodiscard]] auto covers(TunAddress const& c) const noexcept -> bool {
                if (c.family!=4 && c.family!=6) return false;
                auto const& v=by_fam[c.family==4?0:1]; auto it=std::ranges::upper_bound(v,c.bytes,{},[](auto const& x) noexcept -> auto const& { return x.bytes; });
                return it!=v.begin() && cidr_covers(*std::prev(it),c);
            }
        };
    }
    inline constexpr std::size_t max_tun_excludes=65536;
    struct TunDefaultOptions { std::uint32_t capture_table=60000,bypass_table=60001,priority=10000,mark=0x6e780001; std::optional<platform::RoutingMarkFilter> include_mark, exclude_mark; std::uint32_t route_table=60002; bool dynamic_route_table=false; std::uint32_t mark_mask=0xffffffffU; bool block_disabled_family=false; };
    enum class TunPolicyError { configuration,state,conflict,unsupported,netlink,ownership,readback,drift };
    struct TunPolicyFailure { TunPolicyError code; std::optional<platform::netlink::Failure> netlink; };
    struct TunPolicyCleanup {std::size_t removed=0,preserved=0,uncertain=0,settings_restored=0,settings_preserved=0;bool descriptors_closed=false;};
    template<class Hooks=platform::netlink::NoHooks> class TunDefaultPolicy {
        using Clock=tun_policy_detail::Clock; using Route=tun_network_detail::GatewayRouteRecord; using Rule=platform::routing::Rule; using Socket=platform::netlink::Socket<Hooks>;
        template<class Record> using Entry=tun_policy_detail::Entry<Record>;
        TunDefaultOptions options_; Socket socket_; platform::netlink::Watch watch_; platform::routing::IPv4ReversePathLease reverse_;
        tun_policy_detail::SmallList<Entry<Route>,66> routes_; tun_policy_detail::SmallList<Entry<Rule>,160> rules_;
        containers::FlatHashMap<tun_policy_detail::RouteKey,std::size_t,tun_policy_detail::RouteKeyHash> route_index_;
        containers::inplace_vector<TunAddress,32> local_destinations_;
        std::array<bool,2> enabled_{}, blocked_{}; std::array<std::optional<std::array<std::uint8_t,16>>,2> tun_source_{};
        std::uint32_t capture_priority_=0,last_priority_=0; std::int32_t index_=0;
        bool starting_=false,started_=false,stopped_=false,drift_=false,uncertain_=false,watch_local_=false,use_route_table_=false,route_index_valid_=false;
        struct Pending {std::uint16_t type=0;std::uint32_t sequence=0;bool seen=false;};
        Pending pending_; TunPolicyCleanup cleanup_;
        static auto fail(TunPolicyError code) -> std::unexpected<TunPolicyFailure> {return std::unexpected(TunPolicyFailure{code,{}});}
        static auto failure(platform::netlink::Failure value) -> std::unexpected<TunPolicyFailure> {return std::unexpected(TunPolicyFailure{TunPolicyError::netlink,value});}
        auto invalidate() noexcept -> void { uncertain_=drift_=true;reverse_.invalidate(); rules_.for_each([](auto& v){v.owned=false;}); routes_.for_each([](auto& v){v.owned=false;}); }
        auto invalidate_route_table() noexcept -> void { uncertain_=drift_=true; routes_.for_each([&](auto& v){if(v.value.table==options_.route_table)v.owned=false;}); }
        auto rebuild_route_index() -> void {
            if (!use_route_table_) return;
            route_index_valid_=false; route_index_.clear();
            try { route_index_.reserve(routes_.size()); for (std::size_t i=0;i<routes_.size();++i) route_index_[tun_policy_detail::route_key(routes_[i].value)]=i; route_index_valid_=true; }
            catch (...) { route_index_.clear(); route_index_valid_=false; throw; }
        }
        template<class Record,class Entries>
        auto event(platform::netlink::Message message,Record const& value,Entries& entries) -> void {
            namespace d=tun_policy_detail;
            bool ours=message.header.nlmsg_pid==socket_.port_id() && message.header.nlmsg_seq==pending_.sequence && message.header.nlmsg_type==pending_.type;
            auto handle=[&](auto& entry) {
                if(ours && entry.value==value && !pending_.seen) { pending_.seen=true; entry.owned=message.header.nlmsg_type==d::a::RTM_NEWRULE || message.header.nlmsg_type==d::a::RTM_NEWROUTE; }
                else { entry.owned=false; drift_=true; }
            };
            if constexpr (std::same_as<Record,Route>) if (use_route_table_ && route_index_valid_) {
                if (auto it=route_index_.find(d::route_key(value)); it!=route_index_.end() && it->second<routes_.size() && d::same_key(routes_[it->second].value,value)) handle(routes_[it->second]);
                return;
            }
            entries.for_each([&](auto& entry){ if(d::same_key(entry.value,value)) handle(entry); });
        }
        auto owns_table(std::uint32_t tbl) const noexcept -> bool { return tbl==options_.capture_table || tbl==options_.bypass_table || (use_route_table_ && tbl==options_.route_table); }
        auto observe() -> std::expected<void,TunPolicyFailure> {
            namespace d=tun_policy_detail;
            auto drained=watch_.drain(socket_.receive_buffer(),[&](d::n::Message message)->std::expected<void,d::n::Failure> {
                auto copy=message;
                if(message.header.nlmsg_type==d::a::RTM_NEWRULE || message.header.nlmsg_type==d::a::RTM_DELRULE) {
                    copy.header.nlmsg_type=d::a::RTM_NEWRULE;
                    auto parsed=d::r::parse_rule(copy);if(!parsed)return std::unexpected(parsed.error());
                    event(message,*parsed,rules_);
                    if(message.header.nlmsg_pid!=socket_.port_id() &&
                       (parsed->priority<=last_priority_ || ((parsed->mask&options_.mark_mask) && ((parsed->mark^options_.mark)&parsed->mask&options_.mark_mask)==0) || owns_table(parsed->table)))drift_=true;
                } else if(message.header.nlmsg_type==d::a::RTM_NEWROUTE || message.header.nlmsg_type==d::a::RTM_DELROUTE) {
                    copy.header.nlmsg_type=d::a::RTM_NEWROUTE;
                    auto parsed=d::t::parse_route<Route>(copy);if(!parsed)return std::unexpected(parsed.error());
                    event(message,*parsed,routes_);
                    if(parsed->table==d::a::RT_TABLE_MAIN)drift_=true;
                    if(watch_local_ && parsed->table==d::a::RT_TABLE_LOCAL && parsed->type==d::a::RTN_LOCAL)drift_=true;
                    if(message.header.nlmsg_pid!=socket_.port_id() && owns_table(parsed->table))drift_=true;
                } else if(message.header.nlmsg_type==d::a::RTM_NEWNETCONF || message.header.nlmsg_type==d::a::RTM_DELNETCONF) {
                    auto observed=reverse_.observe(message);if(!observed)return observed;
                    drift_|=reverse_.drifted();
                } else if(message.header.nlmsg_type==d::a::RTM_NEWLINK || message.header.nlmsg_type==d::a::RTM_DELLINK) {
                    copy.header.nlmsg_type=d::a::RTM_NEWLINK;
                    auto parsed=d::t::parse_link(copy);if(!parsed)return std::unexpected(parsed.error());
                    if(parsed->index==index_ || routes_.any_of([&](auto const& route){return route.value.index==std::uint32_t(parsed->index);})) drift_=true;
                    reverse_.changed_link(parsed->index); drift_|=reverse_.drifted();
                } else return d::n::fail(d::n::Error::protocol);
                return {};
            });
            if(!drained){invalidate();return failure(drained.error());}
            return {};
        }
        auto synchronize() -> std::expected<void,platform::netlink::Failure> { auto r=observe(); return !r ? std::unexpected(r.error().netlink.value_or(platform::netlink::Failure{platform::netlink::Error::uncertain,{}})) : std::expected<void,platform::netlink::Failure>{}; }
        auto same_link(std::int32_t index,std::array<char,16> name,Clock::time_point deadline) -> bool { auto l=tun_network_detail::View(socket_,index,deadline).link(); return l && *l && (**l).name==name && ((**l).flags&platform::netlink_abi::IFF_UP); }
        template<class Visitor> auto rules(std::uint8_t family,Clock::time_point deadline,Visitor&& visitor) -> std::expected<void,platform::netlink::Failure> {
            namespace d=tun_policy_detail;
            return socket_.dump(d::a::RTM_GETRULE,d::t::native_family(family),deadline,[&](d::n::Message message)->std::expected<void,d::n::Failure> { auto p=d::r::parse_rule(message); return !p ? std::unexpected(p.error()) : visitor(*p); });
        }
        template<class Record> auto count(Record const& desired,Clock::time_point deadline) -> std::expected<std::size_t,TunPolicyFailure> {
            namespace d=tun_policy_detail; std::size_t found=0; bool exact=true;
            auto visit=[&](Record const& value)->std::expected<void,d::n::Failure> { if(d::same_key(value,desired)){++found;exact&=value==desired;} return {}; };
            auto scanned=[&]{ if constexpr(std::same_as<Record,Rule>) return rules(desired.family,deadline,visit); else return d::t::View(socket_,index_,deadline).template routes<Route>(desired.destination.family,visit); }();
            if(!scanned) return failure(scanned.error());
            return exact ? std::expected<std::size_t,TunPolicyFailure>(found) : fail(TunPolicyError::ownership);
        }
        template<class Record> auto request(Record const& value,bool add) -> platform::netlink::Request {
            if constexpr(std::same_as<Record,Rule>) return platform::routing::rule_request(value,add);
            else return (add && value.destination.family==6 && routes_.any_of([&](auto const& e){return e.owned && e.value.destination==value.destination && e.value.table==value.table && e.value.priority==value.priority;}))
                ? tun_network_detail::route_record_request<false>(value,add) : tun_network_detail::route_record_request(value,add);
        }
        template<class Record> auto mutate(Entry<Record>& entry,bool add,Clock::time_point deadline) -> std::expected<void,TunPolicyFailure> {
            auto obs=observe(); if(!obs)return obs;
            if((add && drift_) || (!add && !entry.owned))return fail(TunPolicyError::ownership);
            auto before=count(entry.value,deadline); if(!before)return std::unexpected(before.error());
            if(*before!=(add?0u:1u))return fail(TunPolicyError::conflict);
            obs=observe(); if(!obs)return obs;
            if((add && drift_) || (!add && !entry.owned))return fail(TunPolicyError::ownership);
            auto cmd=request(entry.value,add); pending_={cmd.header().nlmsg_type,socket_.sequence()+1,false}; entry.attempted=true;
            auto ack=socket_.acknowledge(std::move(cmd),deadline); obs=observe();
            if(!obs){pending_={};return obs;}
            bool confirmed=pending_.seen; pending_={};
            if(!ack && !ack.error().may_have_changed){if(add)entry.attempted=false;return failure(ack.error());}
            if(!ack && ack.error().rejected){if(add){entry.attempted=false;entry.owned=false;}return failure(ack.error());}
            if(!confirmed){entry.owned=false;uncertain_=true;return fail(TunPolicyError::ownership);}
            auto after=count(entry.value,deadline); if(!after)return std::unexpected(after.error());
            if(*after!=(add?1u:0u))return fail(TunPolicyError::readback);
            obs=observe(); return !obs ? obs : (add && (!entry.owned || drift_)) ? std::expected<void,TunPolicyFailure>(fail(TunPolicyError::ownership)) : std::expected<void,TunPolicyFailure>{};
        }
        auto dump_route_table(Clock::time_point deadline) -> std::expected<containers::FlatHashMap<tun_policy_detail::RouteKey,std::pair<Route,std::size_t>,tun_policy_detail::RouteKeyHash>,TunPolicyFailure> {
            namespace d=tun_policy_detail; containers::FlatHashMap<d::RouteKey,std::pair<Route,std::size_t>,d::RouteKeyHash> table;
            for (std::uint8_t fam:{4,6}) if (enabled_[fam==4?0:1]) {
                auto sc=d::t::View(socket_,index_,deadline).template routes<Route>(fam,[&](Route r)->std::expected<void,d::n::Failure> {
                    if (r.table==options_.route_table) { auto [it,ins]=table.try_emplace(d::route_key(r),std::pair{std::move(r),std::size_t{1}}); if (!ins) ++it->second.second; } return {};
                });
                if (!sc) return failure(sc.error());
            }
            return table;
        }
        auto mutate_route_table_batch(std::span<Entry<Route>* const> batch,bool add,Clock::time_point deadline,std::vector<tun_policy_detail::RouteKey>* touched=nullptr) -> std::expected<void,TunPolicyFailure> {
            namespace d=tun_policy_detail; if (batch.empty()) return {};
            auto obs=observe(); if (!obs) return obs; if (add && drift_) return fail(TunPolicyError::ownership);
            auto before=dump_route_table(deadline); if (!before) return std::unexpected(before.error());
            for (auto* e : batch) {
                if (!add && !e->owned) return fail(TunPolicyError::ownership);
                auto it=before->find(d::route_key(e->value));
                if (add ? (it!=before->end()) : (it==before->end() || it->second.second!=1 || it->second.first!=e->value)) return fail(add ? TunPolicyError::conflict : TunPolicyError::ownership);
            }
            obs=observe(); if (!obs) return obs;
            for (auto* e : batch) {
                if (add ? drift_ : !e->owned) return fail(TunPolicyError::ownership);
                auto cmd=tun_network_detail::route_record_request(e->value,add);
                struct ClearPending { Pending& p; ~ClearPending() noexcept { p={}; } } clear_p{pending_};
                pending_={cmd.header().nlmsg_type,socket_.sequence()+1,false}; e->attempted=true;
                if (touched) touched->push_back(d::route_key(e->value));
                auto ack=socket_.acknowledge(std::move(cmd),deadline);
                bool const no_op=!ack && (ack.error().rejected || !ack.error().may_have_changed);
                if (add && no_op) { e->attempted=false; e->owned=false; }
                if (touched && no_op) touched->pop_back();
                obs=observe(); if (!obs) return obs;
                bool confirmed=pending_.seen; pending_={};
                if (!ack) { if (!confirmed) { e->owned=false; uncertain_=true; } return failure(ack.error()); }
                if (!confirmed) { e->owned=false; uncertain_=true; return fail(TunPolicyError::ownership); }
                if (!add) e->attempted=false;
            }
            auto after=dump_route_table(deadline); if (!after) return std::unexpected(after.error());
            for (auto* e : batch) { auto it=after->find(d::route_key(e->value)); if (add ? (it==after->end() || it->second.second!=1 || it->second.first!=e->value) : (it!=after->end())) return fail(TunPolicyError::readback); }
            obs=observe(); return !obs ? obs : (add && drift_) ? std::expected<void,TunPolicyFailure>(fail(TunPolicyError::ownership)) : std::expected<void,TunPolicyFailure>{};
        }
        auto make_tun_route(std::uint8_t family,std::uint32_t table,TunAddress dest={}) const noexcept -> Route {
            namespace d=tun_policy_detail; Route r{}; r.destination=dest; r.destination.family=family; r.table=table; r.index=static_cast<std::uint32_t>(index_);
            r.priority=1024; r.protocol=d::a::RTPROT_STATIC; r.scope=family==4?d::a::RT_SCOPE_LINK:d::a::RT_SCOPE_UNIVERSE; r.type=d::a::RTN_UNICAST; r.source=tun_source_[family==4?0:1]; return r;
        }
        auto make_throw_route(TunAddress const& dest) const noexcept -> Route {
            namespace d=tun_policy_detail; Route r{}; r.destination=dest; r.table=options_.route_table; r.priority=1023; r.protocol=d::a::RTPROT_STATIC; r.scope=d::a::RT_SCOPE_UNIVERSE; r.type=d::kRtnThrow; return r;
        }
        auto build_route_table_entries(std::span<TunAddress const> excludes,std::span<TunAddress const> includes,auto&& emit) const -> void {
            namespace d=tun_policy_detail; d::PrefixIndex const exc_index(excludes);
            containers::FlatHashSet<TunAddress,d::AddrHash> exc_seen, inc_seen; exc_seen.reserve(excludes.size()); inc_seen.reserve(includes.size());
            for (std::uint8_t fam:{4,6}) if (enabled_[fam==4?0:1]) {
                bool has_fam=std::ranges::any_of(includes,[fam](auto const& p){return p.family==fam;});
                if (!has_fam) emit(make_tun_route(fam,options_.route_table));
                else for (auto const& inc : includes) if (inc.family==fam && !exc_index.covers(inc) && inc_seen.insert(inc).second) emit(make_tun_route(fam,options_.route_table,inc));
                for (auto const& exc : excludes) if (exc.family==fam && exc_seen.insert(exc).second) emit(make_throw_route(exc));
            }
        }
        auto preflight(TunNetworkOptions const& network,Clock::time_point deadline,std::span<TunAddress const> excludes,std::array<char,16> const& device_name,TunRedirectOptions const& redirect,std::span<TunAddress const> includes={}) -> std::expected<void,TunPolicyFailure> {
            namespace d=tun_policy_detail;
            for(std::size_t i=0;i<network.address_count;++i) { auto idx=network.addresses[i].family==4?0:1; enabled_[idx]=true; if (!tun_source_[idx]) tun_source_[idx]=network.addresses[i].bytes; }
            for (auto const& prefix : excludes) if (!d::valid_policy_prefix(prefix,false) || !enabled_[prefix.family==4 ? 0 : 1]) return fail(TunPolicyError::configuration);
            for(std::uint8_t family:{4,6}) {
                bool const active = enabled_[family==4?0:1]; if (!active && !options_.block_disabled_family) continue;
                auto scanned=rules(family,deadline,[&](Rule const& rule)->std::expected<void,d::n::Failure> {
                    bool local=rule.priority==0 && rule.table==d::a::RT_TABLE_LOCAL && rule.action==d::a::FR_ACT_TO_TBL && !rule.destination && !rule.complex && !rule.flags && !rule.mask && !rule.mark && !rule.ip_protocol && !rule.destination_ports && !rule.uid_range && !rule.iifname;
                    return ((rule.priority<=last_priority_ && !local) || ((rule.mask&options_.mark_mask) && ((rule.mark^options_.mark)&rule.mask&options_.mark_mask)==0) || owns_table(rule.table)) ? d::n::fail(d::n::Error::configuration) : std::expected<void,d::n::Failure>{};
                });
                if(!scanned) { if (!active && (scanned.error().system==std::errc::address_family_not_supported || scanned.error().system==std::errc::operation_not_supported)) continue; return scanned.error().code==d::n::Error::configuration ? fail(TunPolicyError::conflict) : failure(scanned.error()); }
                if (!active) { blocked_[family==4?0:1]=true; continue; }
                TunPolicyError rejected=TunPolicyError::conflict;
                scanned=d::t::View(socket_,index_,deadline).template routes<Route>(family,[&](Route route)->std::expected<void,d::n::Failure> {
                    if(owns_table(route.table))return d::n::fail(d::n::Error::configuration);
                    if(watch_local_ && enabled_[family==4?0:1] && route.table==d::a::RT_TABLE_LOCAL && route.type==d::a::RTN_LOCAL && std::ranges::find(local_destinations_,route.destination)==local_destinations_.end()) {
                        if (local_destinations_.size()==local_destinations_.capacity() || !d::t::valid(route.destination,true)) { rejected=TunPolicyError::unsupported; return d::n::fail(d::n::Error::configuration); }
                        local_destinations_.push_back(route.destination);
                    }
                    if(!enabled_[family==4?0:1] || route.table!=d::a::RT_TABLE_MAIN)return {};
                    if(route.complex || !route.index || route.index==std::uint32_t(index_) || route.type!=d::a::RTN_UNICAST || route.flags || routes_.size()==64) { rejected=TunPolicyError::unsupported; return d::n::fail(d::n::Error::configuration); }
                    route.table=options_.bypass_table;route.protocol=d::a::RTPROT_STATIC; routes_.push_back({route}); return {};
                });
                if(!scanned) return scanned.error().code==d::n::Error::configuration ? fail(rejected) : failure(scanned.error());
            }
            std::expected<void,TunPolicyFailure> link_ok;
            routes_.for_each([&](auto const& entry) {
                if (!link_ok) return;
                auto link=d::t::View(socket_,entry.value.index,deadline).link();
                if(!link) link_ok=failure(link.error());
                else if(!*link || ((**link).flags&(d::a::IFF_UP|d::a::IFF_LOWER_UP))!=(d::a::IFF_UP|d::a::IFF_LOWER_UP) || (**link).type==d::a::ARPHRD_NONE || (**link).type==d::a::ARPHRD_LOOPBACK) link_ok=fail(TunPolicyError::unsupported);
                else if(entry.value.destination.family==4) if(auto added=reverse_.add(entry.value.index,(**link).name);!added) link_ok=failure(added.error());
            });
            if (!link_ok) return link_ok;
            bool has_selector_filters = options_.include_mark || options_.exclude_mark || redirect.include_uid_count || redirect.exclude_uid_count || redirect.include_if_count || redirect.exclude_if_count;
            if (enabled_[0] && has_selector_filters) if (auto added=reverse_.add(index_,device_name); !added) return failure(added.error());
            if (enabled_[0]) for (auto const& ifn : std::span(redirect.include_interfaces).first(redirect.include_if_count)) {
                auto link=d::t::View(socket_,0,deadline).link(std::string_view(ifn.data(),std::char_traits<char>::length(ifn.data())));
                if (!link) return failure(link.error());
                if (*link && ((**link).flags&d::a::IFF_UP)) if (auto added=reverse_.add((**link).index,(**link).name); !added) return failure(added.error());
            }
            if (auto reverse=reverse_.prepare(socket_,deadline); !reverse) return failure(reverse.error());
            routes_.sort_head([](auto const& left,auto const& right){return bool(left.value.gateway)<bool(right.value.gateway);});
            for(std::uint8_t family:{4,6})if(enabled_[family==4?0:1]) {
                routes_.push_back({make_tun_route(family,options_.capture_table)});
                Rule bypass{.family=family,.action=d::a::FR_ACT_TO_TBL,.protocol=d::a::RTPROT_STATIC,.table=options_.bypass_table,.priority=options_.priority,.mark=options_.mark,.mask=options_.mark_mask};
                rules_.push_back({bypass}); auto guard=bypass; guard.priority++; guard.table=0; guard.action=d::a::FR_ACT_UNREACHABLE; rules_.push_back({guard});
                auto priority=options_.priority+2; std::uint32_t target_table = use_route_table_ ? options_.route_table : options_.capture_table;
                auto emit_bypass_pair=[&](Rule r) {
                    r.action=d::a::FR_ACT_TO_TBL; r.protocol=d::a::RTPROT_STATIC; r.table=options_.bypass_table; r.priority=priority++; rules_.push_back({r});
                    r.priority=priority++; r.table=0; r.action=d::a::FR_ACT_UNREACHABLE; rules_.push_back({r});
                };
                if (options_.exclude_mark) emit_bypass_pair(Rule{.family=family,.mark=options_.exclude_mark->mark,.mask=options_.exclude_mark->mask});
                for (auto const& u : std::span(redirect.exclude_uids).first(redirect.exclude_uid_count)) emit_bypass_pair(Rule{.family=family,.uid_range=d::r::UidRange{u.min,u.max}});
                for (auto const& ifn : std::span(redirect.exclude_interfaces).first(redirect.exclude_if_count)) emit_bypass_pair(Rule{.family=family,.iifname=ifn});
                auto capture_protected=[&](Rule take,std::uint32_t tbl) {
                    take.mask=options_.include_mark ? options_.include_mark->mask : 0; take.mark=options_.include_mark ? options_.include_mark->mark : 0; take.table=tbl; take.action=d::a::FR_ACT_TO_TBL;
                    if (!redirect.include_uid_count && !redirect.include_if_count) { take.priority=priority++; rules_.push_back({take}); return; }
                    for (auto const& u : std::span(redirect.include_uids).first(redirect.include_uid_count)) { auto r=take; r.priority=priority++; r.uid_range=d::r::UidRange{u.min,u.max}; rules_.push_back({r}); }
                    for (auto const& ifn : std::span(redirect.include_interfaces).first(redirect.include_if_count)) { auto r=take; r.priority=priority++; r.iifname=ifn; rules_.push_back({r}); }
                };
                for (auto const& prefix:std::span(redirect.protected_destinations).first(redirect.protected_count)) if (prefix.family==family) capture_protected(Rule{.family=family,.protocol=d::a::RTPROT_STATIC,.destination=d::r::DestinationPrefix{prefix.bytes,prefix.prefix}},options_.capture_table);
                if (!use_route_table_) { containers::inplace_vector<TunAddress,d::kInlineRuleExcludeCap> seen_exc; for (auto const& prefix : excludes) if (prefix.family==family && !std::ranges::contains(seen_exc,prefix)) { seen_exc.push_back(prefix); emit_bypass_pair(Rule{.family=family,.destination=d::r::DestinationPrefix{prefix.bytes,prefix.prefix}}); } }
                for (auto proto:{std::uint8_t{6},std::uint8_t{17}}) if (proto==6 ? redirect.tcp_dns : redirect.udp_dns) capture_protected(Rule{.family=family,.protocol=d::a::RTPROT_STATIC,.ip_protocol=proto,.destination_ports=std::array<std::uint16_t,2>{53,53}},target_table);
                auto cap_prio=capture_priority_;
                auto emit_capture=[&](std::optional<d::r::UidRange> uid,std::optional<std::array<char,16>> iif) {
                    Rule c{.family=family,.action=d::a::FR_ACT_TO_TBL,.protocol=d::a::RTPROT_STATIC,.table=target_table,.priority=cap_prio++,.uid_range=uid,.iifname=iif};
                    if (options_.include_mark) {
                        c.mark=options_.include_mark->mark; c.mask=options_.include_mark->mask; rules_.push_back({c});
                        if (!use_route_table_) { c.priority=cap_prio++; c.table=0; c.action=d::a::FR_ACT_UNREACHABLE; rules_.push_back({c}); }
                    } else if (!uid && !iif) { c.mark=options_.mark; c.mask=options_.mark_mask; c.flags=d::a::FIB_RULE_INVERT; rules_.push_back({c}); }
                    else rules_.push_back({c});
                };
                if (!redirect.include_uid_count && !redirect.include_if_count) emit_capture(std::nullopt,std::nullopt);
                else {
                    for (auto const& u : std::span(redirect.include_uids).first(redirect.include_uid_count)) emit_capture(d::r::UidRange{u.min,u.max},std::nullopt);
                    for (auto const& ifn : std::span(redirect.include_interfaces).first(redirect.include_if_count)) emit_capture(std::nullopt,ifn);
                }
            }
            for(std::uint8_t family:{4,6}) if (blocked_[family==4?0:1]) rules_.push_back({Rule{.family=family,.action=d::a::FR_ACT_UNREACHABLE,.protocol=d::a::RTPROT_STATIC,.table=0,.priority=capture_priority_,.mark=options_.mark,.mask=options_.mark_mask,.flags=d::a::FIB_RULE_INVERT}});
            if (use_route_table_) { build_route_table_entries(excludes,includes,[&](Route r){routes_.push_back({std::move(r)});}); rebuild_route_index(); }
            auto observed=observe(); return !observed ? observed : drift_ ? std::expected<void,TunPolicyFailure>(fail(TunPolicyError::drift)) : std::expected<void,TunPolicyFailure>{};
        }
      public:
        TunDefaultPolicy()=default; TunDefaultPolicy(TunDefaultPolicy const&)=delete; auto operator=(TunDefaultPolicy const&) -> TunDefaultPolicy& =delete;
        ~TunDefaultPolicy(){if(!stopped_)(void)stop(Clock::now()+std::chrono::seconds(2));}
        template<class LeaseHooks> [[nodiscard]] auto start(TunNetworkLease<LeaseHooks>& lease,TunDefaultOptions options,
            Clock::time_point deadline,Clock::time_point rollback_deadline,std::span<TunAddress const> excludes={},
            TunRedirectOptions const& redirect={},std::span<TunAddress const> includes={}) -> std::expected<void,TunPolicyFailure> {
            namespace d=tun_policy_detail;
            if(starting_ || stopped_)return fail(TunPolicyError::state);
            starting_=true;options_=options;if(!options_.mark_mask)options_.mark_mask=0xffffffffU;watch_local_=redirect.port!=0;auto const& network=lease.network_options();
            use_route_table_=options.dynamic_route_table || !includes.empty() || excludes.size()>d::kInlineRuleExcludeCap;
            auto valid_uids=[](std::span<TunUidRange const> s){return std::ranges::all_of(s,[](auto const& u){return u.min<=u.max;});};
            auto valid_ifs=[](std::span<std::array<char,16> const> s){return std::ranges::all_of(s,d::valid_ifname);};
            if (excludes.size()>max_tun_excludes || includes.size()>max_tun_excludes || redirect.protected_count>redirect.protected_destinations.size() ||
                redirect.include_uid_count>redirect.include_uids.size() || redirect.exclude_uid_count>redirect.exclude_uids.size() ||
                redirect.include_if_count>redirect.include_interfaces.size() || redirect.exclude_if_count>redirect.exclude_interfaces.size() ||
                !valid_uids(std::span(redirect.include_uids).first(redirect.include_uid_count)) || !valid_uids(std::span(redirect.exclude_uids).first(redirect.exclude_uid_count)) ||
                !valid_ifs(std::span(redirect.include_interfaces).first(redirect.include_if_count)) || !valid_ifs(std::span(redirect.exclude_interfaces).first(redirect.exclude_if_count)) ||
                (options.include_mark && !options.include_mark->valid()) || (options.exclude_mark && !options.exclude_mark->valid()) ||
                options.capture_table<256 || options.bypass_table<256 || options.capture_table==options.bypass_table ||
                (use_route_table_ && (options.route_table<256 || options.route_table==options.capture_table || options.route_table==options.bypass_table)) ||
                !options_.mark || (options_.mark & ~options_.mark_mask) || !options.priority || network.route_count || !d::t::validate(network)) return fail(TunPolicyError::configuration);
            for (auto const& prefix : includes) if (!d::valid_policy_prefix(prefix,true) || !std::ranges::any_of(std::span(network.addresses).first(network.address_count),[&](auto const& addr){return addr.family==prefix.family;})) return fail(TunPolicyError::configuration);
            std::size_t cap_selectors = (redirect.include_uid_count || redirect.include_if_count) ? (std::size_t(redirect.include_uid_count) + redirect.include_if_count) : std::size_t{1};
            std::size_t pre_slots = 2 + (options.exclude_mark ? 2u : 0u) + 2u*redirect.exclude_uid_count + 2u*redirect.exclude_if_count + cap_selectors*(redirect.protected_count + redirect.tcp_dns + redirect.udp_dns) + (use_route_table_ ? 0u : 2u*excludes.size());
            std::size_t cap_slots = cap_selectors * ((options.include_mark && !use_route_table_) ? 2u : 1u);
            if (options.priority > 32765 || pre_slots + cap_slots > 32766u - options.priority) return fail(TunPolicyError::configuration);
            capture_priority_=static_cast<std::uint32_t>(options.priority+pre_slots); last_priority_=static_cast<std::uint32_t>(capture_priority_+cap_slots-1);
            auto device=lease.verified_device(deadline); if(!device)return fail(TunPolicyError::ownership); index_=device->index;
            if(auto opened=socket_.open();!opened)return failure(opened.error());
            std::array groups{d::a::RTNLGRP_IPV4_NETCONF,d::a::RTNLGRP_LINK,d::a::RTNLGRP_IPV4_ROUTE,d::a::RTNLGRP_IPV6_ROUTE,d::a::RTNLGRP_IPV4_RULE,d::a::RTNLGRP_IPV6_RULE};
            if(auto opened=watch_.open(groups);!opened)return failure(opened.error());
            auto result=preflight(network,deadline,excludes,device->name,redirect,includes);
            if(result) if(auto rev=reverse_.start([&]{return synchronize();},[&](auto index,auto name){return same_link(index,name,deadline);}); !rev) result=failure(rev.error());
            if(result) routes_.for_each([&](auto& e){if(result && (!use_route_table_ || e.value.table!=options_.route_table)) result=mutate(e,true,deadline);});
            if(result && use_route_table_) { std::vector<Entry<Route>*> bulk; routes_.for_each([&](auto& e){if(e.value.table==options_.route_table) bulk.push_back(&e);}); result=mutate_route_table_batch(bulk,true,deadline); }
            if(result) rules_.for_each([&](auto& entry){if(result)result=mutate(entry,true,deadline);});
            if(result){auto still=lease.verified_device(deadline);if(!still || still->index!=index_)result=fail(TunPolicyError::ownership);}
            if(!result){(void)stop(rollback_deadline);return result;}
            started_=true;return {};
        }
        auto reconcile_route(Route const& route,bool add,Clock::time_point deadline) -> bool {
            if (Clock::now()>=deadline || (!add && (!observe() || drift_))) return false;
            auto cmd=tun_network_detail::route_record_request(route,add);
            pending_={cmd.header().nlmsg_type,socket_.sequence()+1,false};
            auto ack=socket_.acknowledge(std::move(cmd),deadline); auto obs=observe();
            bool ok=obs.has_value() && (ack.has_value() || pending_.seen); pending_={}; return ok;
        }
        [[nodiscard]] auto update_routes(std::span<TunAddress const> excludes,std::span<TunAddress const> includes,Clock::time_point deadline,Clock::time_point rollback_deadline={}) -> std::expected<void,TunPolicyFailure> {
            namespace d=tun_policy_detail;
            if(!started_ || stopped_ || !use_route_table_) return fail(TunPolicyError::state);
            if (auto obs=observe(); !obs) return obs; else if (drift_ || uncertain_) return fail(TunPolicyError::drift);
            if(excludes.size()>max_tun_excludes || includes.size()>max_tun_excludes) return fail(TunPolicyError::configuration);
            for (auto const& p : excludes) if (!d::valid_policy_prefix(p,false) || !enabled_[p.family==4 ? 0 : 1]) return fail(TunPolicyError::configuration);
            for (auto const& p : includes) if (!d::valid_policy_prefix(p,true) || !enabled_[p.family==4 ? 0 : 1]) return fail(TunPolicyError::configuration);
            containers::FlatHashMap<d::RouteKey,Route,d::RouteKeyHash> desired, pre_table;
            build_route_table_entries(excludes,includes,[&](Route r){desired.emplace(d::route_key(r),std::move(r));});
            std::vector<d::RouteKey> rem_uni, rem_thr, add_uni, add_thr_safe, add_thr_carve; std::vector<TunAddress> pre_uni, pre_thr;
            struct AddUndo { d::RouteKey key; Route route; bool attempted=false, cleared=false, guarded=false; };
            struct RemUndo { d::RouteKey key; Route route; bool attempted=false, restored=false; };
            std::vector<AddUndo> undo_adds; std::vector<RemUndo> undo_rems; containers::FlatHashMap<d::RouteKey,std::size_t,d::RouteKeyHash> rem_undo_pos, add_undo_pos;
            routes_.for_each([&](auto const& e) {
                if (e.value.table!=options_.route_table || !e.owned) return;
                auto k=d::route_key(e.value); pre_table.emplace(k,e.value); (e.value.type==d::kRtnThrow ? pre_thr : pre_uni).push_back(e.value.destination);
                if (!desired.contains(k)) { (e.value.type==d::kRtnThrow ? rem_thr : rem_uni).push_back(k); rem_undo_pos.emplace(k,undo_rems.size()); undo_rems.push_back({k,e.value}); }
            });
            d::PrefixIndex const pre_uni_idx(pre_uni), pre_thr_idx(pre_thr);
            auto pre_captured=[&](TunAddress const& dst){ return pre_uni_idx.covers(dst) && !pre_thr_idx.covers(dst); };
            std::size_t max_guards=0;
            for (auto const& [k,r] : desired) if (!pre_table.contains(k)) {
                bool const carve=(r.type==d::kRtnThrow && pre_captured(r.destination)); max_guards+=carve;
                (r.type==d::kRtnThrow ? (carve ? add_thr_carve : add_thr_safe) : add_uni).push_back(k); add_undo_pos.emplace(k,undo_adds.size()); undo_adds.push_back({k,r});
            }
            // Preallocate route storage, batches, and undo journal before the first kernel mutation.
            routes_.reserve_extra(undo_adds.size() + undo_rems.size() + max_guards);
            std::vector<Entry<Route>*> b_add_thr_safe, b_add_uni, b_add_thr_carve, b_rem_uni, b_rem_thr;
            std::vector<d::RouteKey> touched_rems, touched_adds; touched_rems.reserve(undo_rems.size()); touched_adds.reserve(undo_adds.size());
            auto erase_unattempted=[&]() noexcept { route_index_valid_=false; route_index_.clear(); routes_.erase_if([&](auto const& e){return e.value.table==options_.route_table && !e.owned && !e.attempted;}); };
            auto sweep_clean=[&]() noexcept { erase_unattempted(); try { rebuild_route_index(); } catch (...) { route_index_.clear(); route_index_valid_=false; } };
            try {
                route_index_valid_=false; route_index_.clear();
                for (auto const& ua : undo_adds) routes_.push_back({ua.route});
                rebuild_route_index();
                auto resolve=[&](auto const& keys,bool owned) {
                    std::vector<Entry<Route>*> out; out.reserve(keys.size());
                    for (auto const& k : keys) if (auto it=route_index_.find(k); it!=route_index_.end() && it->second<routes_.size() && routes_[it->second].value.table==options_.route_table && routes_[it->second].owned==owned) out.push_back(&routes_[it->second]);
                    return out;
                };
                b_add_thr_safe=resolve(add_thr_safe,false); b_add_uni=resolve(add_uni,false); b_add_thr_carve=resolve(add_thr_carve,false); b_rem_uni=resolve(rem_uni,true); b_rem_thr=resolve(rem_thr,true);
            } catch (...) { erase_unattempted(); throw; }
            auto try_dump=[&](Clock::time_point dl) noexcept { try { return dump_route_table(dl); } catch (...) { return decltype(dump_route_table(dl))(fail(TunPolicyError::readback)); } };
            auto find_entry=[&](d::RouteKey const& k) noexcept -> Entry<Route>* {
                if (route_index_valid_) { auto it=route_index_.find(k); return (it!=route_index_.end() && it->second<routes_.size() && d::route_key(routes_[it->second].value)==k) ? &routes_[it->second] : nullptr; }
                Entry<Route>* found=nullptr; routes_.for_each([&](auto& e){ if (!found && d::route_key(e.value)==k) found=&e; }); return found;
            };
            auto rollback=[&](bool prev_drift) -> bool {
                auto const rb_dl=rollback_deadline!=Clock::time_point{} ? rollback_deadline : Clock::now()+std::chrono::seconds(2);
                (void)observe(); bool policy_breach=false, any_guarded=false;
                auto is_owned=[&](d::RouteKey const& k) noexcept { auto* e=find_entry(k); return e && e->owned; };
                auto track=[&](d::RouteKey const& k,Route const& r) noexcept { if (auto* e=find_entry(k)) e->attempted=true; else { route_index_valid_=false; route_index_.clear(); routes_.push_back({r,true,false}); } };
                auto has_unrestored_sub_throw=[&](TunAddress const& dst) noexcept { return std::ranges::any_of(undo_rems,[&](auto const& ur){ return ur.attempted && ur.route.type==d::kRtnThrow && !ur.restored && d::cidr_covers(dst,ur.route.destination); }); };
                auto guard_throw=[&](AddUndo& ua) -> bool {
                    if (ua.route.type!=d::kRtnThrow || !pre_captured(ua.route.destination) || ua.guarded) return true;
                    if (Clock::now()>=rb_dl || has_unrestored_sub_throw(ua.route.destination)) return false;
                    Route g=make_tun_route(ua.route.destination.family,options_.route_table,ua.route.destination); g.priority=1022;
                    track(d::route_key(g),g); if (!reconcile_route(g,true,rb_dl)) return false; ua.guarded=true; any_guarded=true; return true;
                };
                auto mark_unguarded=[&]() noexcept { for (auto const& ua : undo_adds) if (ua.attempted && ua.route.type==d::kRtnThrow && !ua.cleared && !ua.guarded && pre_captured(ua.route.destination)) policy_breach=true; };
                auto restore_all_rems=[&]{
                    for (bool want_thr : {true,false}) for (auto& ur : undo_rems) { if (!ur.attempted || (ur.route.type==d::kRtnThrow)!=want_thr || ur.restored) continue; if (Clock::now()>=rb_dl) { policy_breach=true; break; } track(ur.key,ur.route); if (reconcile_route(ur.route,true,rb_dl)) ur.restored=true; else policy_breach=true; }
                    for (auto const& ur : undo_rems) if (ur.attempted && !ur.restored) policy_breach=true;
                };
                auto const now1=Clock::now(); auto const dump_dl=now1<rb_dl ? now1+(rb_dl-now1)/2 : rb_dl;
                auto live=(now1<rb_dl) ? try_dump(dump_dl) : decltype(dump_route_table(dump_dl))(fail(TunPolicyError::readback));
                if (!live) {
                    restore_all_rems();
                    if (!policy_breach) for (auto& ua : undo_adds) if (ua.attempted && ua.route.type!=d::kRtnThrow && is_owned(ua.key)) if (Clock::now()>=rb_dl || !reconcile_route(ua.route,false,rb_dl)) break;
                    for (auto& ua : undo_adds) if (ua.attempted && ua.route.type==d::kRtnThrow && !ua.cleared && !ua.guarded) {
                        if (Clock::now()>=rb_dl) break; if (has_unrestored_sub_throw(ua.route.destination)) continue;
                        if (is_owned(ua.key) && reconcile_route(ua.route,false,rb_dl)) ua.cleared=true; else (void)guard_throw(ua);
                    }
                    invalidate_route_table(); return false;
                }
                for (auto& ur : undo_rems) if (ur.attempted) if (auto lit=live->find(ur.key); lit!=live->end() && lit->second.first==ur.route) ur.restored=true;
                for (auto const& [k,r] : pre_table) { auto uit=rem_undo_pos.find(k); if (uit!=rem_undo_pos.end() && undo_rems[uit->second].attempted) continue; auto it=live->find(k); if (it==live->end() || it->second.first!=r) policy_breach=true; }
                restore_all_rems();
                if (!policy_breach) for (auto& ua : undo_adds) if (ua.attempted && ua.route.type!=d::kRtnThrow) {
                    auto lit=live->find(ua.key); if (lit==live->end()) continue;
                    bool mine=is_owned(ua.key) || (!prev_drift && !drift_ && lit->second.second==1 && lit->second.first==ua.route);
                    if (Clock::now()>=rb_dl || !mine || !reconcile_route(ua.route,false,rb_dl)) { policy_breach=true; break; }
                }
                for (auto& ua : undo_adds) if (ua.attempted && ua.route.type==d::kRtnThrow && !ua.cleared && !ua.guarded) {
                    auto lit=live->find(ua.key); if (lit==live->end()) { ua.cleared=true; continue; }
                    if (Clock::now()>=rb_dl) { mark_unguarded(); break; } if (has_unrestored_sub_throw(ua.route.destination)) { policy_breach=true; continue; }
                    bool mine=is_owned(ua.key) || (!prev_drift && !drift_ && lit->second.second==1 && lit->second.first==ua.route);
                    if (mine && reconcile_route(ua.route,false,rb_dl)) ua.cleared=true; else { policy_breach=true; (void)guard_throw(ua); }
                }
                auto verified=(!policy_breach && !any_guarded && Clock::now()<rb_dl) ? try_dump(rb_dl) : decltype(live)(fail(TunPolicyError::readback));
                bool exact=verified && verified->size()==pre_table.size() && std::ranges::all_of(pre_table,[&](auto const& kv){ auto it=verified->find(kv.first); return it!=verified->end() && it->second.second==1 && it->second.first==kv.second; });
                if (!observe() || !exact || prev_drift || drift_ || policy_breach || any_guarded) { invalidate_route_table(); return false; }
                route_index_valid_=false; route_index_.clear();
                routes_.erase_if([&](auto const& e){return e.value.table==options_.route_table && !pre_table.contains(d::route_key(e.value));});
                routes_.for_each([&](auto& e){if(e.value.table==options_.route_table){e.owned=true;e.attempted=true;}}); uncertain_=false;
                try { rebuild_route_index(); } catch (...) { route_index_.clear(); route_index_valid_=false; }
                return true;
            };
            bool const prev_drift=drift_;
            auto sync_attempted=[&]() noexcept -> bool {
                bool any=false;
                for (auto const& k : touched_rems) if (auto it=rem_undo_pos.find(k); it!=rem_undo_pos.end()) { undo_rems[it->second].attempted=true; any=true; }
                for (auto const& k : touched_adds) if (auto it=add_undo_pos.find(k); it!=add_undo_pos.end()) { undo_adds[it->second].attempted=true; any=true; }
                return any;
            };
            std::expected<void,TunPolicyFailure> res;
            try {
                if (res=mutate_route_table_batch(b_add_thr_safe,true,deadline,&touched_adds); res) if (res=mutate_route_table_batch(b_add_uni,true,deadline,&touched_adds); res) if (res=mutate_route_table_batch(b_add_thr_carve,true,deadline,&touched_adds); res) if (res=mutate_route_table_batch(b_rem_uni,false,deadline,&touched_rems); res) if (res=mutate_route_table_batch(b_rem_thr,false,deadline,&touched_rems); res) { if (auto obs=observe(); !obs || drift_) res=!obs ? obs : fail(TunPolicyError::drift); else { sweep_clean(); return {}; } }
            } catch (...) { pending_={}; route_index_valid_=false; route_index_.clear(); if (sync_attempted()) try { (void)rollback(prev_drift); } catch (...) { invalidate_route_table(); } else { erase_unattempted(); try { rebuild_route_index(); } catch (...) {} } throw; }
            if (!sync_attempted()) { erase_unattempted(); try { rebuild_route_index(); } catch (...) {} return drift_ ? fail(TunPolicyError::drift) : res; }
            try { return rollback(prev_drift) ? res : fail(TunPolicyError::drift); } catch (...) { invalidate_route_table(); throw; }
        }
        [[nodiscard]] auto check() -> std::expected<void,TunPolicyFailure> { if(!started_ || stopped_) return fail(TunPolicyError::state); auto o=observe(); return !o ? o : (drift_ || uncertain_) ? std::expected<void,TunPolicyFailure>(fail(TunPolicyError::drift)) : std::expected<void,TunPolicyFailure>{}; }
        [[nodiscard]] auto stop(Clock::time_point deadline) noexcept -> TunPolicyCleanup {
            if(stopped_)return cleanup_;started_=false;
            if constexpr(Socket::cancellable)socket_.disable_cancellation();
            if(watch_.native_handle()>=0)(void)observe();
            auto remove=[&](auto& entry) {
                if(!entry.attempted)return; if(!entry.owned){++cleanup_.preserved;if(uncertain_)++cleanup_.uncertain;return;}
                if(mutate(entry,false,deadline))++cleanup_.removed;else ++cleanup_.uncertain;
            };
            rules_.for_each([&](auto& e){if(e.value.table==options_.capture_table || (use_route_table_ && e.value.table==options_.route_table) || e.value.priority>=capture_priority_)remove(e);});
            if (use_route_table_) try {
                std::vector<Entry<Route>*> rt; routes_.for_each([&](auto& e){if(e.value.table==options_.route_table && e.attempted){if(e.owned)rt.push_back(&e);else remove(e);}});
                if (!rt.empty() && mutate_route_table_batch(rt,false,deadline)) cleanup_.removed+=rt.size();
                else for (auto* e : rt) { if (e->owned) remove(*e); else if (!e->attempted) ++cleanup_.removed; else ++cleanup_.uncertain; }
            } catch (...) { routes_.for_each([&](auto& e){if(e.value.table==options_.route_table)remove(e);}); }
            routes_.for_each([&](auto& e){if(e.value.table==options_.capture_table)remove(e);}); rules_.for_each_reverse([&](auto& e){if(e.value.table!=options_.capture_table && (!use_route_table_ || e.value.table!=options_.route_table) && e.value.priority<capture_priority_)remove(e);});
            routes_.for_each_reverse([&](auto& e){if(e.value.table==options_.bypass_table)remove(e);});
            auto reverse=reverse_.stop([&]{return synchronize();},[&](auto index,auto name){return same_link(index,name,deadline);});
            cleanup_.settings_restored=reverse.restored;cleanup_.settings_preserved=reverse.preserved;cleanup_.uncertain+=reverse.uncertain; socket_.close();watch_.close();stopped_=true;cleanup_.descriptors_closed=true;return cleanup_;
        }
        [[nodiscard]] auto native_handle() const noexcept -> int{return watch_.native_handle();} [[nodiscard]] auto local_destinations() const noexcept -> std::span<TunAddress const> {return local_destinations_;} [[nodiscard]] auto cleanup() const noexcept -> TunPolicyCleanup{return cleanup_;} [[nodiscard]] auto drained() const noexcept -> bool{return stopped_ && cleanup_.descriptors_closed && !cleanup_.uncertain;}
    };
}
