export module packet.tun_policy_routes;
import std;
import platform.netlink_abi;
import platform.netlink_codec;
import platform.routing_rule;
import containers.inplace_vector;
import packet.tun_network_types;
import packet.tun_network_records;

export namespace packet::tun_policy_detail {
    inline auto parse_policy_rule(platform::netlink::Message message, bool recovering)
        -> std::expected<platform::routing::Rule, platform::netlink::Failure> {
        auto rule = platform::routing::parse_rule(message);
        // Linux reports FIB_RULE_IIF_DETACHED after the last TUN fd closes.
        // This is live link state, never a flag to send in RTM_DELRULE.
        // Only recovery, after proving the device is gone, may ignore it.
        constexpr std::uint32_t iif_detached = 0x00000008;
        if (recovering && rule && rule->iifname) rule->flags &= ~iif_detached;
        return rule;
    }

    inline auto valid_ifname(std::array<char,16> const& name) noexcept -> bool {
        auto nul = std::ranges::find(name, '\0');
        return name.front() && nul != name.end() &&
            std::ranges::all_of(nul, name.end(), [](char c) { return c == '\0'; });
    }
    inline auto valid_policy_prefix(TunAddress const& p, bool allow_default) noexcept -> bool {
        if (p.prefix) return tun_network_detail::valid(p, true);
        return allow_default && (p.family == 4 || p.family == 6) &&
            std::ranges::all_of(p.bytes, [](auto b) { return b == 0; });
    }

    template<class Record> struct Entry {Record value;bool attempted=false,owned=false;};
    template<class T,std::size_t InlineN> class SmallList {
        containers::inplace_vector<T,InlineN> head_; std::vector<T> tail_;
    public:
        [[nodiscard]] auto size() const noexcept -> std::size_t { return head_.size()+tail_.size(); }
        auto operator[](this auto& self,std::size_t i) noexcept -> decltype(auto) {
            return i<self.head_.size() ? self.head_[i] : self.tail_[i-self.head_.size()];
        }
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
    inline auto route_key(tun_network_detail::GatewayRouteRecord const& v) noexcept -> RouteKey { return {v.destination,v.table,v.priority,v.index}; }
    inline auto same_key(tun_network_detail::GatewayRouteRecord const& l,tun_network_detail::GatewayRouteRecord const& r) noexcept -> bool { return route_key(l)==route_key(r); }

    // A metric change cannot change the winning route when this is the only
    // default in its family. Keep both metrics across separate netlink drains
    // during an add-before-delete replacement. The bypass copy stays intact.
    class DefaultRoutePath {
        using Route = tun_network_detail::GatewayRouteRecord;
        std::optional<Route> current_;
        std::optional<std::uint32_t> pending_metric_;
        bool ambiguous_ = false;
    public:
        auto remember(Route const& route) noexcept -> void {
            if (route.destination.prefix) return;
            if (current_) ambiguous_ = true;
            else current_ = route;
        }

        [[nodiscard]] auto observe(Route route, bool added) noexcept -> bool {
            if (!current_ || ambiguous_) return false;
            auto const metric = std::exchange(route.priority, current_->priority);
            if (route != *current_) return false;
            if (added) {
                if (metric == current_->priority) return true;
                if (pending_metric_ && metric != *pending_metric_) return false;
                pending_metric_ = metric;
                return true;
            }
            if (!pending_metric_) return false;
            if (metric == current_->priority) current_->priority = *pending_metric_;
            else if (metric != *pending_metric_) return false;
            pending_metric_.reset();
            return true;
        }
    };

    // Only active families copy main routes into the bypass table. A family
    // protected by an installed unreachable rule does not depend on its MAIN.
    // Device notifications, rule ownership and private tables are checked by
    // the caller independently of this decision.
    inline auto observe_main(DefaultRoutePath& path,tun_network_detail::GatewayRouteRecord const& route,
        bool added,bool blocked,std::uint32_t tun_index) noexcept -> bool {
        if (blocked) return route.index!=tun_index;
        return path.observe(route,added);
    }

    // FIB follows local address changes, but a mirrored route's preferred
    // source is still tied to the address present when it was installed.
    inline auto observe_local(tun_network_detail::GatewayRouteRecord const& route,bool added,
        std::uint32_t tun_index,bool fib_local,std::uint32_t bypass_table,auto const& routes) noexcept -> bool {
        if (route.index==tun_index || !fib_local) return false;
        auto const& removed=route.destination;
        if (added || removed.prefix!=(removed.family==4 ? 32 : 128)) return true;
        // Preflight places the mirrored routes first. Avoid walking the entire
        // dynamic include/exclude table on an unrelated local address change.
        for (std::size_t i=0;i<routes.size();++i) {
            auto const& value=routes[i].value;
            if (value.table!=bypass_table) break;
            if (value.destination.family==removed.family && value.source && *value.source==removed.bytes) return false;
        }
        return true;
    }

    inline auto make_throw_route(TunAddress const& dest,std::uint32_t table) noexcept -> tun_network_detail::GatewayRouteRecord {
        namespace a=platform::netlink_abi;
        tun_network_detail::GatewayRouteRecord r{};
        r.destination=dest; r.table=table; r.priority=1023; r.protocol=a::RTPROT_STATIC;
        r.scope=a::RT_SCOPE_UNIVERSE; r.type=a::RTN_THROW;
        return r;
    }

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
