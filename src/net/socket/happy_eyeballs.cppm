export module net.happy_eyeballs;
import std;

export namespace net {
    // RFC 8305 Section 5: Connection Attempt Delay (300 ms recommended).
    inline constexpr std::chrono::milliseconds kHappyEyeballsFallbackDelay{300};

    struct AddressFamilyOrder {
        bool has_v4 = false, has_v6 = false;
        bool needs_interleave = false;
    };

    // In an already interleaved list, any run of equal families is a suffix.
    // A switch after such a run means a candidate can be brought forward.
    template<class T, class IsV6>
    [[nodiscard]] auto address_family_order(std::span<T const> candidates, IsV6&& is_v6) -> AddressFamilyOrder {
        AddressFamilyOrder order;
        if (candidates.empty()) return order;
        bool previous = is_v6(candidates.front());
        (previous ? order.has_v6 : order.has_v4) = true;
        bool repeated = false;
        for (auto const& item : candidates.subspan(1)) {
            bool v6 = is_v6(item);
            (v6 ? order.has_v6 : order.has_v4) = true;
            if (previous == v6) repeated = true;
            else if (repeated) { order.needs_interleave = true; break; }
            previous = v6;
        }
        return order;
    }

    // RFC 8305 section 4. Two monotonic cursors preserve family order while
    // copying each endpoint only once, directly into the result.
    template<class T, class IsV6>
    [[nodiscard]] auto interleave_happy_eyeballs(std::span<T const> candidates, IsV6&& is_v6, bool prefer_ipv6 = true) -> std::vector<T> {
        std::vector<T> out;
        out.reserve(candidates.size());
        auto append = [&](std::size_t& cursor, bool family) {
            while (cursor < candidates.size()) {
                auto const& item = candidates[cursor++];
                if (is_v6(item) == family) {
                    out.push_back(item);
                    return;
                }
            }
        };
        std::size_t primary = 0, secondary = 0;
        while (primary < candidates.size() || secondary < candidates.size()) {
            append(primary, prefer_ipv6);
            append(secondary, !prefer_ipv6);
        }
        return out;
    }
}
