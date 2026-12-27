// Canonical inclusive ranges shared by rule indexes, NXMM and nftables.
export module platform.ip_intervals;
import std;
import encoding.endian;

export namespace platform::ip {
    using Bytes = std::array<std::uint8_t,16>;
    struct V4Interval { std::uint32_t first, last; };
    struct V6Interval { Bytes first, last; };

    [[nodiscard]] auto ipv4_range(Bytes const& address,unsigned prefix) noexcept -> V4Interval {
        auto first=encoding::read_be32(std::span(address).first<4>());
        if (prefix>=32) return {first,first};
        auto mask=prefix ? 0xffffffffu << (32u-prefix) : 0u;
        first&=mask;
        return {first,first | ~mask};
    }

    [[nodiscard]] auto ipv6_range(Bytes const& address,unsigned prefix) noexcept -> V6Interval {
        V6Interval range{address,address};
        if (prefix>=128) return range;
        auto bytes=prefix/8;
        if (auto rem=prefix%8) {
            auto mask=static_cast<std::uint8_t>(0xffu << (8u-rem));
            range.first[bytes]&=mask;
            range.last[bytes]|=static_cast<std::uint8_t>(~mask);
            ++bytes;
        }
        std::fill(range.first.begin()+bytes,range.first.end(),std::uint8_t{0});
        std::fill(range.last.begin()+bytes,range.last.end(),std::uint8_t{0xff});
        return range;
    }

    [[nodiscard]] auto successor(Bytes value) noexcept -> std::optional<Bytes> {
        for (auto i=value.size();i>0;--i)
            if (++value[i-1]!=0) return value;
        return std::nullopt;
    }

    auto merge(std::vector<V4Interval>& ranges) -> void;
    auto merge(std::vector<V6Interval>& ranges) -> void;
}

module :private;

namespace platform::ip {
    auto merge(std::vector<V4Interval>& ranges) -> void {
        if (ranges.size()<2) return;
        std::ranges::sort(ranges,[](V4Interval a,V4Interval b) { return a.first<b.first; });
        std::size_t out=0;
        for (std::size_t i=1;i<ranges.size();++i) {
            auto& last=ranges[out].last;
            if (ranges[i].first<=last || ranges[i].first==last+1u)
                last=std::max(last,ranges[i].last);
            else ranges[++out]=ranges[i];
        }
        ranges.resize(out+1);
    }

    auto merge(std::vector<V6Interval>& ranges) -> void {
        if (ranges.size()<2) return;
        // Equal starts collapse to their maximum end regardless of tie order.
        std::ranges::sort(ranges,[](V6Interval const& a,V6Interval const& b) { return a.first<b.first; });
        std::size_t out=0;
        for (std::size_t i=1;i<ranges.size();++i) {
            auto& last=ranges[out].last;
            if (ranges[i].first>last) {
                // Only a gap needs an increment. A larger start proves last
                // is strictly below the all-ones address.
                if (ranges[i].first!=*successor(last)) {
                    ranges[++out]=ranges[i];
                    continue;
                }
            }
            if (last<ranges[i].last) last=ranges[i].last;
        }
        ranges.resize(out+1);
    }
}
