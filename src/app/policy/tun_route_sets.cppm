// Expand TUN route-address-set and route-exclude-address-set CIDRs from rule sets.
export module policy.tun_route_sets;
import std;
import platform.ip_address;
import rules;

export namespace route_config::detail {
    inline constexpr std::size_t max_tun_route_cidrs = 65536;

    auto collect_ip_cidrs(rules::RuleSet const& set, std::vector<std::string>& out,
        bool include_v4, bool include_v6) -> void;

    auto collect_ip_cidrs_mmap(rules::MmapMatcher const& mm, std::vector<std::string>& out,
        bool include_v4, bool include_v6) -> std::expected<void, std::string>;
}

module :private;

namespace route_config::detail {
    namespace {
        // The same set can serve separate v4 and v6 devices. Keep one overflow
        // entry per family so the enabled routes can never be silently truncated.
        struct Cidrs {
            std::vector<std::string>& out;
            std::array<std::size_t,2> left;
            std::unordered_set<std::string> seen;
            Cidrs(std::vector<std::string>& dst, bool v4, bool v6)
                : out(dst), left{v4 ? max_tun_route_cidrs+1 : 0, v6 ? max_tun_route_cidrs+1 : 0} {}
            auto push(std::string cidr, bool v6) -> void {
                if (left[v6] && seen.insert(cidr).second) {
                    out.push_back(std::move(cidr));
                    --left[v6];
                }
            }
            auto visit(rules::Rule const& r) -> void {
                if (r.type == "ip-cidr") {
                    bool v6 = r.value.contains(':');
                    if (left[v6]) push(r.value, v6);
                } else if (r.type == "and" || r.type == "or") {
                    for (auto const& ch : r.children) visit(ch);
                }
            }
        };
    }

    auto collect_ip_cidrs(rules::RuleSet const& set, std::vector<std::string>& out,
        bool include_v4, bool include_v6) -> void {
        Cidrs cidrs(out, include_v4, include_v6);
        for (auto const& r : set.rules) cidrs.visit(r);
    }

    auto collect_ip_cidrs_mmap(rules::MmapMatcher const& mm, std::vector<std::string>& out,
        bool include_v4, bool include_v6) -> std::expected<void, std::string> {
        Cidrs cidrs(out, include_v4, include_v6);
        if (!mm.ip_cidr_match_source()) {
            if (include_v4) {
                for (std::uint32_t i = 0; i < mm.v4_count() && cidrs.left[0]; ++i) {
                    auto [lo, hi] = mm.v4_at(i);
                    std::uint64_t cur = lo, end = hi;
                    while (cur <= end && cidrs.left[0]) {
                        unsigned tz = cur == 0 ? 32u : static_cast<unsigned>(std::countr_zero(cur));
                        std::uint64_t rem = end - cur + 1;
                        unsigned max_k = rem >= (std::uint64_t{1} << 32) ? 32u : static_cast<unsigned>(63 - std::countl_zero(rem));
                        unsigned k = std::min(tz, max_k);
                        auto cidr = std::format("{}.{}.{}.{}/{}", (cur >> 24) & 0xffu, (cur >> 16) & 0xffu,
                            (cur >> 8) & 0xffu, cur & 0xffu, 32u - k);
                        cidrs.push(std::move(cidr), false);
                        cur += (std::uint64_t{1} << k);
                    }
                }
            }
            if (include_v6) {
                using V6 = std::array<std::uint8_t, 16>;
                auto ctz = [](V6 const& v) noexcept -> unsigned {
                    for (int idx = 15; idx >= 0; --idx)
                        if (v[static_cast<std::size_t>(idx)] != 0)
                            return static_cast<unsigned>((15 - idx) * 8 + std::countr_zero(v[static_cast<std::size_t>(idx)]));
                    return 128u;
                };
                auto fits = [](V6 const& cur, V6 const& end, unsigned k) noexcept -> bool {
                    if (k == 128) return cur == V6{} && end == V6{255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255};
                    V6 top = cur;
                    unsigned b = 15 - (k / 8), r = k % 8;
                    if (r) top[b] |= static_cast<std::uint8_t>((1u << r) - 1u);
                    for (std::size_t j = b + 1; j < 16; ++j) top[j] = 0xffu;
                    return top <= end;
                };
                auto add_p2 = [](V6 cur, unsigned k, bool& wrapped) noexcept -> V6 {
                    wrapped = false;
                    if (k >= 128) { wrapped = true; return V6{}; }
                    unsigned carry = 1u << (k % 8);
                    for (int j = static_cast<int>(15 - (k / 8)); j >= 0 && carry; --j) {
                        unsigned s = static_cast<unsigned>(cur[static_cast<std::size_t>(j)]) + carry;
                        cur[static_cast<std::size_t>(j)] = static_cast<std::uint8_t>(s & 0xffu);
                        carry = s >> 8;
                    }
                    wrapped = carry != 0;
                    return cur;
                };
                for (std::uint32_t i = 0; i < mm.v6_count() && cidrs.left[1]; ++i) {
                    auto [cur, end] = mm.v6_at(i);
                    while (cidrs.left[1]) {
                        unsigned k = ctz(cur);
                        while (k > 0 && !fits(cur, end, k)) --k;
                        auto txt = platform::format_ip_address(cur);
                        if (!txt) return std::unexpected("cannot format TUN IPv6 route");
                        cidrs.push(std::format("{}/{}", *txt, 128u - k), true);
                        bool wrapped = false;
                        cur = add_p2(cur, k, wrapped);
                        if (wrapped || cur > end) break;
                    }
                }
            }
        }
        if (mm.tail_beve_bytes() > 0 && (cidrs.left[0] || cidrs.left[1])) {
            auto tail = rules::parse_beve(mm.tail_beve());
            if (!tail) return std::unexpected(tail.error().message);
            for (auto const& r : tail->rules) cidrs.visit(r);
        }
        return {};
    }
}
