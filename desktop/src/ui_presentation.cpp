module desktop.ui_presentation;

import std;
import desktop.http_control;
import desktop.os;
import policy.explain;

namespace desktop_ui_helpers {
    auto is_timeout_member_state(std::string_view st) noexcept -> bool {
        return st == "timeout" || st == "unreachable" || st == "error" || st == "failed" || st == "down" || st == "unhealthy";
    }

    auto compute_latency_spectrum(std::span<LatencySample const> samples) -> GroupLatencySpectrum {
        GroupLatencySpectrum out{};
        if (samples.empty()) return out;
        int fast = 0, good = 0, mid = 0, slow = 0, timeout = 0;
        std::vector<int> healthy_ms;
        healthy_ms.reserve(samples.size());
        for (auto const& s : samples) {
            if (s.latency_ms > 0) {
                healthy_ms.push_back(s.latency_ms);
                out.max_ms = std::max(out.max_ms, s.latency_ms);
                if (s.latency_ms < 80) ++fast;
                else if (s.latency_ms < 180) ++good;
                else if (s.latency_ms < 350) ++mid;
                else ++slow;
            } else if (s.timed_out) {
                ++timeout;
            }
        }
        int const counted = fast + good + mid + slow + timeout;
        if (counted == 0) return out;
        float const denom = static_cast<float>(counted);
        out.fast_ratio = static_cast<float>(fast) / denom;
        out.good_ratio = static_cast<float>(good) / denom;
        out.mid_ratio = static_cast<float>(mid) / denom;
        out.slow_ratio = static_cast<float>(slow) / denom;
        out.timeout_ratio = static_cast<float>(timeout) / denom;
        out.has_data = true;
        if (!healthy_ms.empty()) {
            std::ranges::sort(healthy_ms);
            std::size_t const n = healthy_ms.size();
            out.p50_ms = (n % 2 == 1)
                ? healthy_ms[n / 2]
                : (healthy_ms[n / 2 - 1] + healthy_ms[n / 2]) / 2;
        }
        return out;
    }

    auto compute_group_latency_spectrum(std::span<const desktop::OutboundMemberSnapshot> members) -> GroupLatencySpectrum {
        std::vector<LatencySample> samples;
        samples.reserve(members.size());
        for (auto const& m : members) {
            samples.push_back({static_cast<int>(m.latency_ms), m.latency_ms <= 0 && is_timeout_member_state(m.state)});
        }
        return compute_latency_spectrum(samples);
    }

    auto compute_traffic_scale(double bytes, double max_bytes) noexcept -> float {
        if (!std::isfinite(bytes) || !std::isfinite(max_bytes) || bytes <= 0.0 || max_bytes <= 0.0) return 0.0f;
        return static_cast<float>(std::clamp(bytes / max_bytes, 0.0, 1.0));
    }

    auto trim_palette_ws(std::string_view s) -> std::string_view {
        while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
        while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
        return s;
    }

    auto normalize_domain_candidate(std::string_view raw) -> std::string {
        auto trimmed = trim_palette_ws(raw);
        std::string low;
        low.reserve(trimmed.size());
        for (unsigned char c : trimmed) low.push_back(static_cast<char>(std::tolower(c)));
        std::string_view s{low};
        if (s.starts_with("https://")) s.remove_prefix(8);
        else if (s.starts_with("http://")) s.remove_prefix(7);
        if (auto slash = s.find('/'); slash != std::string_view::npos) s = s.substr(0, slash);
        if (auto colon = s.rfind(':'); colon != std::string_view::npos && s.find(':') == colon) {
            auto port_part = s.substr(colon + 1);
            bool all_digits = !port_part.empty() && std::ranges::all_of(port_part, [](unsigned char c) { return std::isdigit(c) != 0; });
            if (all_digits) s = s.substr(0, colon);
        }
        while (!s.empty() && s.back() == '.') s.remove_suffix(1);
        return std::string{s};
    }

    auto looks_like_domain_query(std::string_view raw) -> bool {
        auto s = trim_palette_ws(raw);
        if (s.empty() || s.front() == '>') return false;
        for (unsigned char c : s) {
            if (std::isspace(c)) return false;
        }
        auto dom = normalize_domain_candidate(s);
        if (dom.size() < 4 || dom.size() > 253) return false;
        auto dot = dom.find('.');
        if (dot == std::string::npos || dot == 0 || dot + 2 > dom.size()) return false;
        if (dom.contains("..")) return false;
        for (unsigned char c : dom) {
            if (!(std::isalnum(c) || c == '-' || c == '.')) return false;
        }
        auto last_dot = dom.rfind('.');
        auto tld = std::string_view(dom).substr(last_dot + 1);
        if (tld.size() < 2) return false;
        return std::ranges::any_of(tld, [](unsigned char c) { return std::isalpha(c) != 0; });
    }

    // Subsequence + substring fuzzy scorer (-1 = no match, higher = better match)
    auto palette_fuzzy_score(std::string_view query_raw, std::string_view target_raw) -> int {
        auto q = trim_palette_ws(query_raw);
        if (q.empty()) return 1;
        auto to_low = [](std::string_view sv) {
            std::string r;
            r.reserve(sv.size());
            for (unsigned char c : sv) r.push_back(static_cast<char>(std::tolower(c)));
            return r;
        };
        auto ql = to_low(q);
        auto tl = to_low(target_raw);
        if (tl == ql) return 1000;
        if (tl.starts_with(ql)) return 750 - static_cast<int>(tl.size() - ql.size());
        if (auto pos = tl.find(ql); pos != std::string::npos) {
            return 500 - static_cast<int>(pos * 4);
        }
        std::size_t qi = 0;
        int score = 100;
        int streak = 0;
        for (std::size_t ti = 0; ti < tl.size() && qi < ql.size(); ++ti) {
            if (tl[ti] == ql[qi]) {
                ++qi;
                ++streak;
                score += 12 + streak * 6;
            } else {
                streak = 0;
            }
        }
        return qi == ql.size() ? score : -1;
    }

    auto explain_rule(std::filesystem::path const& config_path, std::string_view inbound,
        std::string_view network, std::string_view target, std::string_view metadata,
        std::optional<std::string_view> draft, bool en) -> std::expected<ExplainSummary, std::string> {
        std::vector<std::string_view> fields;
        constexpr std::string_view space = " \t\n\r\f\v";
        while (!metadata.empty()) {
            auto begin = metadata.find_first_not_of(space);
            if (begin == metadata.npos) break;
            metadata.remove_prefix(begin);
            auto end = metadata.find_first_of(space);
            fields.push_back(metadata.substr(0, end));
            if (end == metadata.npos) break;
            metadata.remove_prefix(end);
        }
        auto path = desktop::os::path_to_utf8(config_path);
        auto result = draft ? diagnostics::explain_text(*draft, path, inbound, network, target, fields)
                            : diagnostics::explain_file(path, inbound, network, target, fields);
        if (!result) return std::unexpected(std::move(result.error()));
        ExplainSummary out{
            .outbound = std::move(result->outbound), .action = std::move(result->action),
            .dns = std::move(result->dns), .udp_timeout_ms = result->udp_timeout_ms,
        };
        if (result->rule_index) {
            auto index = *result->rule_index;
            if (std::in_range<int>(index)) out.rule_index = static_cast<int>(index);
            out.rule = (en ? "Rule #" : "规则 #") + std::to_string(index + 1);
        } else if (out.action.starts_with("needs-")) {
            out.outbound.clear();
            if (out.action == "needs-resolve") out.rule = en ? "Resolved IP required" : "需要解析结果";
            else if (out.action == "needs-sniff") out.rule = en ? "Protocol required" : "需要协议识别";
            else out.rule = en ? "More metadata required" : "需要更多匹配条件";
        } else {
            out.rule = en ? "Default" : "默认规则";
        }
        return out;
    }

    static auto parse_ipv6_octets(std::string_view raw) noexcept -> std::optional<std::array<std::uint8_t, 16>> {
        if (raw.size() < 2 || raw.contains('.')) return std::nullopt;
        auto dbl = raw.find("::");
        if (dbl != std::string_view::npos && raw.find("::", dbl + 2) != std::string_view::npos) return std::nullopt;
        auto parse_groups = [](std::string_view part, std::array<std::uint16_t, 8>& dst, std::size_t& count) noexcept -> bool {
            count = 0;
            if (part.empty()) return true;
            std::size_t pos = 0;
            while (pos <= part.size()) {
                auto colon = part.find(':', pos);
                auto grp = (colon == std::string_view::npos) ? part.substr(pos) : part.substr(pos, colon - pos);
                if (grp.empty() || grp.size() > 4 || count >= 8) return false;
                std::uint16_t val = 0;
                for (char c : grp) {
                    int d = (c >= '0' && c <= '9') ? (c - '0')
                        : (c >= 'a' && c <= 'f') ? (10 + c - 'a')
                        : (c >= 'A' && c <= 'F') ? (10 + c - 'A') : -1;
                    if (d < 0) return false;
                    val = static_cast<std::uint16_t>((val << 4) | static_cast<std::uint16_t>(d));
                }
                dst[count++] = val;
                if (colon == std::string_view::npos) break;
                pos = colon + 1;
            }
            return true;
        };
        std::array<std::uint16_t, 8> left{}, right{}, full{};
        std::size_t ln = 0, rn = 0;
        if (dbl == std::string_view::npos) {
            if (!parse_groups(raw, left, ln) || ln != 8) return std::nullopt;
            full = left;
        } else {
            if (!parse_groups(raw.substr(0, dbl), left, ln)) return std::nullopt;
            if (!parse_groups(raw.substr(dbl + 2), right, rn)) return std::nullopt;
            if (ln + rn >= 8) return std::nullopt;
            for (std::size_t i = 0; i < ln; ++i) full[i] = left[i];
            for (std::size_t i = 0; i < rn; ++i) full[8 - rn + i] = right[i];
        }
        std::array<std::uint8_t, 16> out{};
        for (std::size_t i = 0; i < 8; ++i) {
            out[i * 2] = static_cast<std::uint8_t>((full[i] >> 8) & 0xffu);
            out[i * 2 + 1] = static_cast<std::uint8_t>(full[i] & 0xffu);
        }
        return out;
    }

    auto is_fakeip_address(std::string_view addr) noexcept -> bool {
        if (addr.starts_with("198.18.") || addr.starts_with("198.19.")) return true;
        if (auto v6 = parse_ipv6_octets(addr)) {
            if (((*v6)[0] & 0xfe) == 0xfc) return true; // fc00::/7 ULA
            if ((*v6)[0] == 0x01 && (*v6)[1] == 0 && (*v6)[2] == 0 && (*v6)[3] == 0 &&
                (*v6)[4] == 0 && (*v6)[5] == 0 && (*v6)[6] == 0 && (*v6)[7] == 0) {
                return true; // RFC 6666 100::/64 discard prefix
            }
        }
        return false;
    }

    auto format_restart_reasons(std::span<std::string const> reasons) -> std::string {
        std::string out;
        for (std::size_t i = 0; i < reasons.size(); ++i) {
            if (reasons[i].empty()) continue;
            if (!out.empty()) out += ", ";
            out += reasons[i];
        }
        return out;
    }

    auto runtime_has_degraded_component(desktop::RuntimeComponentsSnapshot const& c) noexcept -> bool {
        if (!c.has_components) return false;
        auto bad = [](desktop::ComponentHealthSnapshot const& x) noexcept {
            return !x.healthy || x.state == "degraded" || x.state == "failed" || x.state == "error";
        };
        return bad(c.listeners) || bad(c.dns) || bad(c.tun) || bad(c.endpoints);
    }

    auto normalize_component_state(desktop::ComponentHealthSnapshot const& c) noexcept -> std::string_view {
        if (!c.healthy) return "degraded";
        if (!c.state.empty()) return c.state;
        return "disabled";
    }
}
