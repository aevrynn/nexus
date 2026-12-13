export module packet.tun_network_plan;
import std;
import containers.flat_hash_set;
import platform.ip_address;

export namespace packet {
    struct TunCidr {
        std::uint8_t family = 0; // 4 or 6
        std::array<std::uint8_t, 16> address{};
        std::uint8_t prefix = 0;
        auto operator==(TunCidr const&) const -> bool = default;
    };

    [[nodiscard]] inline auto parse_tun_cidr(std::string_view text, bool allow_zero = false) -> std::optional<TunCidr> {
        auto slash = text.find('/');
        if (slash == std::string_view::npos || slash == 0 || slash + 1 >= text.size())
            return std::nullopt;
        if (text.find('/', slash + 1) != std::string_view::npos) return std::nullopt;
        auto pfx_sv = text.substr(slash + 1);
        if (pfx_sv.size() > 3 || (pfx_sv.size() > 1 && pfx_sv.front() == '0')) return std::nullopt;
        unsigned prefix = 0;
        auto [end, ec] = std::from_chars(pfx_sv.data(), pfx_sv.data() + pfx_sv.size(), prefix);
        if (ec != std::errc{} || end != pfx_sv.data() + pfx_sv.size()) return std::nullopt;
        auto parsed = platform::parse_ip_address(text.substr(0, slash));
        if (!parsed) return std::nullopt;
        std::uint8_t family = parsed->size == 4 ? 4 : 6;
        unsigned max_prefix = family == 4 ? 32u : 128u;
        unsigned min_prefix = allow_zero ? 0u : 1u;
        if (prefix < min_prefix || prefix > max_prefix) return std::nullopt;
        TunCidr out{.family = family, .address = parsed->bytes, .prefix = static_cast<std::uint8_t>(prefix)};
        if (family == 4) std::fill(out.address.begin() + 4, out.address.end(), 0);
        return out;
    }

    [[nodiscard]] inline auto mask_tun_cidr(TunCidr cidr) noexcept -> TunCidr {
        std::size_t bytes = cidr.family == 6 ? 16 : cidr.family == 4 ? 4 : 0;
        if (!bytes) return cidr;
        std::size_t keep = cidr.prefix / 8;
        std::size_t rem = cidr.prefix % 8;
        if (keep < bytes && rem)
            cidr.address[keep] &= static_cast<std::uint8_t>(0xffu << (8 - rem));
        for (std::size_t i = keep + (rem != 0); i < cidr.address.size(); ++i)
            cidr.address[i] = 0;
        return cidr;
    }

    [[nodiscard]] constexpr auto tun_cidr_covers(TunCidr const& outer, TunCidr const& inner) noexcept -> bool {
        if (outer.family != inner.family || (outer.family != 4 && outer.family != 6)) return false;
        std::uint8_t const max_bits = outer.family == 4 ? 32u : 128u;
        if (outer.prefix > max_bits || inner.prefix > max_bits || outer.prefix > inner.prefix) return false;
        std::size_t const full_bytes = outer.prefix / 8u;
        for (std::size_t i = 0; i < full_bytes; ++i)
            if (outer.address[i] != inner.address[i]) return false;
        std::uint8_t const rem = static_cast<std::uint8_t>(outer.prefix % 8u);
        if (rem != 0) {
            std::uint8_t const mask = static_cast<std::uint8_t>(0xffu << (8u - rem));
            if ((outer.address[full_bytes] & mask) != (inner.address[full_bytes] & mask)) return false;
        }
        return true;
    }

    struct TunCidrHash {
        [[nodiscard]] auto operator()(TunCidr const& c) const noexcept -> std::size_t {
            std::size_t h = (std::size_t(c.family) << 8) ^ c.prefix;
            for (auto b : c.address) h = (h ^ b) * 1099511628211ull;
            return h;
        }
    };

    class TunPrefixIndex {
        std::array<std::vector<TunCidr>, 2> by_fam_{};
    public:
        explicit TunPrefixIndex(std::span<TunCidr const> prefixes) {
            for (auto const& raw : prefixes) {
                if (raw.family != 4 && raw.family != 6) continue;
                by_fam_[raw.family == 4 ? 0 : 1].push_back(mask_tun_cidr(raw));
            }
            for (auto& v : by_fam_) {
                std::ranges::sort(v, [](TunCidr const& a, TunCidr const& b) noexcept {
                    return a.address < b.address || (a.address == b.address && a.prefix < b.prefix);
                });
                std::size_t w = 0;
                for (auto const& p : v)
                    if (!w || !tun_cidr_covers(v[w - 1], p)) v[w++] = p;
                v.resize(w);
            }
        }
        [[nodiscard]] auto covers(TunCidr const& raw) const noexcept -> bool {
            if (raw.family != 4 && raw.family != 6) return false;
            auto const c = mask_tun_cidr(raw);
            auto const& v = by_fam_[c.family == 4 ? 0 : 1];
            auto it = std::ranges::upper_bound(v, c.address, {}, [](auto const& x) noexcept -> auto const& { return x.address; });
            return it != v.begin() && tun_cidr_covers(*std::prev(it), c);
        }
    };

    struct TunRoutePlanInput {
        std::optional<TunCidr> inet4, inet6;
        std::uint16_t mtu = 1500;
        bool auto_route = false, route_exclude_private = false;
        std::vector<TunCidr> includes, excludes;
    };

    struct TunRoutePlan {
        std::vector<TunCidr> addresses, routes, excludes, optional_excludes;
        std::uint16_t mtu = 1500;
    };

    [[nodiscard]] inline auto plan_cross_platform_tun_routes(TunRoutePlanInput const& input)
        -> std::expected<TunRoutePlan, std::string> {
        if (input.mtu < 68 || input.mtu > 65535)
            return std::unexpected("TUN MTU must be between 68 and 65535");
        if (input.inet6 && input.mtu < 1280)
            return std::unexpected("IPv6 TUN requires MTU >= 1280");
        auto push_unique = [](std::vector<TunCidr>& dst, TunCidr const& val) {
            if (!std::ranges::contains(dst, val)) dst.push_back(val);
        };
        auto family_enabled = [&](std::uint8_t family) noexcept -> bool {
            return (family == 4 && input.inet4) || (family == 6 && input.inet6);
        };
        auto valid_cidr = [](TunCidr const& c, bool allow_zero = false) noexcept -> bool {
            std::uint8_t min_pfx = allow_zero ? 0u : 1u;
            return (c.family == 4 && c.prefix >= min_pfx && c.prefix <= 32) ||
                   (c.family == 6 && c.prefix >= min_pfx && c.prefix <= 128);
        };
        TunRoutePlan plan;
        plan.mtu = input.mtu;
        if (input.inet4) {
            if (!valid_cidr(*input.inet4) || input.inet4->family != 4)
                return std::unexpected("invalid IPv4 TUN address");
            auto addr = *input.inet4;
            std::fill(addr.address.begin() + 4, addr.address.end(), 0);
            push_unique(plan.addresses, addr);
        }
        if (input.inet6) {
            if (!valid_cidr(*input.inet6) || input.inet6->family != 6)
                return std::unexpected("invalid IPv6 TUN address");
            push_unique(plan.addresses, *input.inet6);
        }
        containers::FlatHashSet<TunCidr, TunCidrHash> seen_exc, seen_rt;
        seen_exc.reserve(input.excludes.size() + 7);
        seen_rt.reserve(input.includes.size() + 4);
        auto push_exc = [&](TunCidr const& val) {
            if (seen_exc.insert(val).second) plan.excludes.push_back(val);
        };
        for (auto const& exc : input.excludes) {
            if (!valid_cidr(exc)) return std::unexpected("invalid route-exclude CIDR");
            if (family_enabled(exc.family)) push_exc(mask_tun_cidr(exc));
        }
        if (input.route_exclude_private) {
            constexpr std::array private_cidrs{
                TunCidr{4, {10}, 8}, TunCidr{4, {172, 16}, 12},
                TunCidr{4, {192, 168}, 16}, TunCidr{4, {100, 64}, 10},
                TunCidr{4, {169, 254}, 16}, TunCidr{6, {0xfc}, 7},
                TunCidr{6, {0xfe, 0x80}, 10}
            };
            for (auto const& exc : private_cidrs)
                if (family_enabled(exc.family)) push_exc(exc);
        }
        TunPrefixIndex const exc_index(plan.excludes);
        auto emit_capture = [&](TunCidr const& candidate) {
            if (!exc_index.covers(candidate) && seen_rt.insert(candidate).second) plan.routes.push_back(candidate);
        };
        if (input.auto_route) {
            if (plan.addresses.empty())
                return std::unexpected("auto-route requires at least one TUN address");
            bool has_v4_inc = false, has_v6_inc = false;
            for (auto const& inc : input.includes) {
                if (!valid_cidr(inc, true)) return std::unexpected("invalid route-include CIDR");
                if (inc.family == 4) has_v4_inc = true;
                else if (inc.family == 6) has_v6_inc = true;
                if (!family_enabled(inc.family)) continue;
                if (inc.prefix == 0) {
                    emit_capture(TunCidr{inc.family, {0}, 1});
                    emit_capture(TunCidr{inc.family, {0x80}, 1});
                } else {
                    emit_capture(mask_tun_cidr(inc));
                }
            }
            if (input.inet4 && !has_v4_inc) {
                emit_capture(TunCidr{4, {0}, 1});
                emit_capture(TunCidr{4, {128}, 1});
            }
            if (input.inet6 && !has_v6_inc) {
                emit_capture(TunCidr{6, {0}, 1});
                emit_capture(TunCidr{6, {0x80}, 1});
            }
        }
        return plan;
    }

    [[nodiscard]] inline auto required_tun_excludes(TunRoutePlan const& plan) -> std::vector<TunCidr> {
        TunPrefixIndex const route_index(plan.routes);
        std::vector<TunCidr> required;
        for (auto const& exc : plan.excludes)
            if (route_index.covers(exc)) required.push_back(exc);
        return required;
    }

    [[nodiscard]] inline auto required_tun_optional_excludes(TunRoutePlan const& plan) -> std::vector<TunCidr> {
        TunPrefixIndex const route_index(plan.routes), hard_index(plan.excludes);
        std::vector<TunCidr> optional;
        for (auto const& exc : plan.optional_excludes)
            if (route_index.covers(exc) && !hard_index.covers(exc) && !std::ranges::contains(optional, exc))
                optional.push_back(exc);
        return optional;
    }

    // Applies a TUN route plan in strict atomic phases:
    // 1) Resolve every exclude route covered by plan.routes (read-only); optional excludes skip when no underlay route exists.
    // 2) Configure interface MTU/addresses.
    // 3) Install all resolved exclude bypass routes.
    // 4) Install capture routes ONLY after all resolved excludes succeed.
    // Any failure in any phase invokes rollback() and aborts.
    template <class ResolveExclude, class ConfigureInterface, class InstallExclude, class InstallCapture, class Rollback>
    [[nodiscard]] auto apply_tun_route_plan(
        TunRoutePlan const& plan,
        ResolveExclude&& resolve_exclude,
        ConfigureInterface&& configure_interface,
        InstallExclude&& install_exclude,
        InstallCapture&& install_capture,
        Rollback&& rollback) -> std::expected<void, std::error_code> {
        auto required = required_tun_excludes(plan);
        auto optional = required_tun_optional_excludes(plan);
        using Resolved = std::remove_cvref_t<decltype(*resolve_exclude(std::declval<TunCidr const&>()))>;
        std::vector<std::pair<TunCidr, Resolved>> resolved_excludes;
        resolved_excludes.reserve(required.size() + optional.size());
        for (auto const& exc : required) {
            auto gw = resolve_exclude(exc);
            if (!gw) {
                rollback();
                return std::unexpected(gw.error());
            }
            resolved_excludes.emplace_back(exc, std::move(*gw));
        }
        for (auto const& exc : optional) {
            auto gw = resolve_exclude(exc);
            if (!gw) {
                if (gw.error() == std::errc::network_unreachable || gw.error() == std::errc::host_unreachable)
                    continue;
                rollback();
                return std::unexpected(gw.error());
            }
            resolved_excludes.emplace_back(exc, std::move(*gw));
        }
        if (auto ec = configure_interface()) {
            rollback();
            return std::unexpected(ec);
        }
        for (auto const& [exc, gw] : resolved_excludes) {
            if (auto ec = install_exclude(exc, gw)) {
                rollback();
                return std::unexpected(ec);
            }
        }
        for (auto const& rt : plan.routes) {
            if (auto ec = install_capture(rt)) {
                rollback();
                return std::unexpected(ec);
            }
        }
        return {};
    }
}
