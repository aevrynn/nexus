export module packet.tun_policy_routes;
import std;
import containers.inplace_vector;
import packet.tun_network_types;
import packet.tun_network_records;

export namespace packet::tun_policy_detail {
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
