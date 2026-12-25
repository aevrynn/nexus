module desktop.ui_actions;

import std;
import desktop.http_control;
import desktop.ui_presentation;
import desktop.workspace_models;

namespace desktop {
    namespace {
        auto to_lower_ascii(std::string_view s) -> std::string {
            std::string out;
            out.reserve(s.size());
            for (unsigned char c : s) out.push_back(static_cast<char>(std::tolower(c)));
            return out;
        }

        auto is_ipv4_literal(std::string_view s) -> bool {
            if (s.empty()) return false;
            int dots = 0;
            int digits = 0;
            for (char c : s) {
                if (c == '.') {
                    if (digits == 0) return false;
                    ++dots;
                    digits = 0;
                } else if (c >= '0' && c <= '9') {
                    ++digits;
                    if (digits > 3) return false;
                } else {
                    return false;
                }
            }
            return dots == 3 && digits > 0;
        }

        auto is_ipv6_literal(std::string_view s) -> bool {
            if (s.size() < 2 || !s.contains(':')) return false;
            for (char c : s) {
                bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!hex && c != ':' && c != '.') return false;
            }
            return true;
        }

        auto strip_host_from_target(std::string_view target) -> std::string {
            while (!target.empty() && (target.front() == ' ' || target.front() == '\t')) target.remove_prefix(1);
            while (!target.empty() && (target.back() == ' ' || target.back() == '\t')) target.remove_suffix(1);
            if (target.empty()) return {};
            if (target.front() == '[') {
                if (auto close = target.find(']'); close != std::string_view::npos && close > 1) {
                    return std::string(target.substr(1, close - 1));
                }
            }
            auto first_colon = target.find(':');
            auto last_colon = target.rfind(':');
            if (first_colon != std::string_view::npos && first_colon == last_colon) {
                return std::string(target.substr(0, last_colon));
            }
            return std::string(target);
        }
    }

    auto extract_rule_match_from_connection(
        std::string_view target,
        int port,
        std::string_view protocol,
        std::string_view outbound,
        std::string_view default_proxy_outbound,
        std::string_view rule_action) -> RuleMatchDraft {
        (void)protocol;
        RuleMatchDraft out{};
        auto host = strip_host_from_target(target);
        if (is_ipv4_literal(host)) {
            out.kind = "ip-cidr";
            out.value = host + "/32";
        } else if (is_ipv6_literal(host)) {
            out.kind = "ip-cidr";
            out.value = host + "/128";
        } else if (!host.empty()) {
            out.kind = "domain-suffix";
            out.value = host;
        } else if (port > 0 && port <= 65535) {
            out.kind = "port";
            out.value = std::to_string(port);
        } else {
            out.kind = "domain-suffix";
            out.value = "example.com";
        }

        std::string clean_out(outbound);
        if (auto slash = clean_out.find('/'); slash != std::string::npos && slash > 0) {
            clean_out = clean_out.substr(0, slash);
        }
        while (!clean_out.empty() && clean_out.back() == ' ') clean_out.pop_back();
        std::string fallback_proxy = default_proxy_outbound.empty() ? "proxy" : std::string(default_proxy_outbound);
        if (rule_action == "reject") {
            out.action = "reject";
            out.outbound.clear();
        } else if (rule_action == "direct") {
            out.action = "route";
            out.outbound = "direct";
        } else if (rule_action == "proxy") {
            out.action = "route";
            out.outbound = std::move(fallback_proxy);
        } else {
            out.action = "route";
            out.outbound = (clean_out.empty() || clean_out == "direct") ? std::move(fallback_proxy) : "direct";
        }
        return out;
    }

    auto pick_quick_nodes(
        std::vector<OutboundMemberSnapshot> const& members,
        std::unordered_set<std::string> const& pinned_names,
        std::size_t max_count) -> std::vector<OutboundMemberSnapshot> {
        if (members.empty() || max_count == 0) return {};
        auto ranked = members;
        std::stable_sort(ranked.begin(), ranked.end(), [&](auto const& a, auto const& b) {
            if (a.selected != b.selected) return a.selected > b.selected;
            bool pa = pinned_names.contains(a.name), pb = pinned_names.contains(b.name);
            if (pa != pb) return pa > pb;
            bool ha = a.latency_ms > 0, hb = b.latency_ms > 0;
            if (ha != hb) return ha > hb;
            if (ha && a.latency_ms != b.latency_ms) return a.latency_ms < b.latency_ms;
            return to_lower_ascii(a.name) < to_lower_ascii(b.name);
        });
        std::vector<OutboundMemberSnapshot> out;
        out.reserve(std::min(max_count, ranked.size()));
        std::unordered_set<std::string> seen;
        for (auto& m : ranked) {
            if (out.size() >= max_count) break;
            if (seen.insert(m.name).second) out.push_back(std::move(m));
        }
        return out;
    }

    namespace {
        auto trim_ascii_ws(std::string_view s) -> std::string_view {
            while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) s.remove_prefix(1);
            while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) s.remove_suffix(1);
            return s;
        }

        auto sanitize_proxy_host(std::string_view raw) -> std::optional<std::string> {
            auto s = trim_ascii_ws(raw);
            if (s.empty() || s == "0.0.0.0" || s == "::" || s == "[::]") return std::string("127.0.0.1");
            bool bracketed = false;
            std::string_view inner = s;
            if (s.front() == '[' || s.back() == ']') {
                if (s.size() < 3 || s.front() != '[' || s.back() != ']') return std::nullopt;
                inner = s.substr(1, s.size() - 2);
                if (!inner.contains(':')) return std::nullopt;
                bracketed = true;
            }
            if (inner.empty() || inner.front() == '-') return std::nullopt;
            for (unsigned char c : inner) {
                bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                          c == '.' || c == '-' || c == ':';
                if (!ok) return std::nullopt;
            }
            if (!bracketed && inner.contains(':')) return std::format("[{}]", inner);
            return std::string(s);
        }

        auto normalize_client_host(std::string_view host) -> std::string {
            auto t = trim_ascii_ws(host);
            if (t.empty() || t == "0.0.0.0" || t == "::" || t == "[::]") return "127.0.0.1";
            return std::string(t);
        }
    }

    auto parse_port_u16(std::string_view text) -> std::optional<std::uint16_t> {
        auto clean = trim_ascii_ws(text);
        if (clean.empty()) return std::nullopt;
        unsigned long val = 0;
        auto [ptr, ec] = std::from_chars(clean.data(), clean.data() + clean.size(), val);
        if (ec != std::errc{} || ptr != clean.data() + clean.size() || val == 0 || val > 65535) return std::nullopt;
        return static_cast<std::uint16_t>(val);
    }

    auto select_system_proxy_endpoint(CoexistingInbounds const& inb)
        -> std::optional<std::pair<std::string, std::uint16_t>> {
        if (inb.mixed.enabled && inb.mixed.port > 0) {
            return std::pair{normalize_client_host(inb.mixed.host), inb.mixed.port};
        }
        if (inb.http.enabled && inb.http.port > 0) {
            return std::pair{normalize_client_host(inb.http.host), inb.http.port};
        }
        if (inb.socks5.enabled && inb.socks5.port > 0) {
            return std::pair{normalize_client_host(inb.socks5.host), inb.socks5.port};
        }
        return std::nullopt;
    }

    auto format_host_port(std::string_view host, std::string_view port) -> std::string {
        auto h = sanitize_proxy_host(host);
        auto p = trim_ascii_ws(port);
        if (!h || p.empty()) return {};
        for (unsigned char c : p) {
            if (c < '0' || c > '9') return {};
        }
        return std::format("{}:{}", *h, p);
    }

    auto build_proxy_export_command(
        std::string_view host,
        std::uint16_t http_port,
        std::uint16_t socks_port,
        std::string_view socks_host) -> std::string {
        if (http_port == 0 && socks_port == 0) return {};
        std::optional<std::string> hh;
        if (http_port > 0 || trim_ascii_ws(socks_host).empty()) {
            hh = sanitize_proxy_host(host);
            if (!hh) return {};
        }
        std::optional<std::string> sh;
        if (socks_port > 0) {
            sh = trim_ascii_ws(socks_host).empty() ? hh : sanitize_proxy_host(socks_host);
            if (!sh) return {};
        }
        std::string cmd = "export";
        if (http_port > 0) {
            cmd += std::format(" http_proxy=http://{0}:{1} https_proxy=http://{0}:{1}", *hh, http_port);
        }
        if (socks_port > 0) {
            cmd += std::format(" all_proxy=socks5://{}:{}", *sh, socks_port);
        } else if (http_port > 0) {
            cmd += std::format(" all_proxy=http://{}:{}", *hh, http_port);
        }
        return cmd;
    }

    auto outbound_protocol_badge(OutboundItem const& ob) -> std::string {
        auto pr = ob.node.protocol;
        if (ob.kind == "custom_kdl" && pr.empty()) return "OUT";
        if (pr == "hysteria2") return "HY2";
        if (pr == "shadowsocks") return "SS";
        if (pr == "shadowtls") return "STLS";
        if (pr == "wireguard") return "WG";
        if (pr == "tailscale") return "TS";
        if (pr == "openvpn-client" || pr == "openvpn") return "OVPN";
        if (pr == "openconnect") return "OC";
        if (pr == "masque-client") return "MASQUE";
        if (pr == "snell" && ob.node.extra.snell_version == 6) return "SNELL6";
        if (pr == "snell" && ob.node.extra.snell_version == 4) return "SNELL4";
        for (char& c : pr) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return pr.empty() ? "OUT" : pr;
    }

    auto outbound_endpoint(OutboundItem const& ob) -> std::string {
        if (!ob.node.server.empty()) return std::format("{}:{}", ob.node.server, ob.node.port);
        if (ob.node.protocol == "tailscale") return ob.node.extra.ts_hostname.empty() ? "tailscale" : ob.node.extra.ts_hostname;
        return ob.kind == "custom_kdl" ? "custom" : "";
    }

    auto is_l3_endpoint_protocol(std::string_view protocol) noexcept -> bool {
        auto p = trim_ascii_ws(protocol);
        for (std::string_view known : {"wireguard", "wg", "tailscale", "openvpn-client", "openvpn-server",
                                       "openvpn", "openconnect", "masque-client", "masque-server"}) {
            if (std::ranges::equal(p, known, std::ranges::equal_to{}, desktop_ui_helpers::fold_ascii,
                                   [](unsigned char c) { return c; })) return true;
        }
        return false;
    }

    auto outbound_scope(WorkspaceDocument const& doc, std::string_view scope) -> std::vector<std::size_t> {
        std::unordered_set<std::string_view> feeds;
        if (scope == "manual") {
            for (auto const& s : doc.subscriptions) if (s.id != "manual") feeds.insert(s.id);
        }
        std::vector<std::size_t> rows;
        if (scope == "all") rows.reserve(doc.outbounds.size());
        for (std::size_t i = 0; i < doc.outbounds.size(); ++i) {
            auto const& ob = doc.outbounds[i];
            if (scope == "all" || (scope == "manual" && !feeds.contains(ob.subscription_id))
                || (scope == "endpoints" && is_l3_endpoint_protocol(ob.node.protocol)) || ob.subscription_id == scope)
                rows.push_back(i);
        }
        return rows;
    }

    auto matches_outbound(std::string_view lower_query, std::string_view name,
        std::string_view badge, std::string_view endpoint, std::string_view detour) -> bool {
        if (lower_query.empty()) return true;
        auto matches = [&](std::string_view text) { return desktop_ui_helpers::contains_folded(text, lower_query); };
        if (matches(name) || matches(badge) || matches(endpoint) || matches(detour)) return true;
        return lower_query.contains(' ') && matches(std::format("{} {} {} {}", name, badge, endpoint, detour));
    }

    auto looks_like_ovpn_config(std::string_view text) noexcept -> bool {
        auto sv = trim_ascii_ws(text);
        if (sv.empty()) return false;
        int signals = 0;
        bool has_remote = false;
        while (!sv.empty()) {
            auto nl = sv.find('\n');
            auto line = trim_ascii_ws(nl == std::string_view::npos ? sv : sv.substr(0, nl));
            sv = (nl == std::string_view::npos) ? std::string_view{} : sv.substr(nl + 1);
            if (line.empty() || line.front() == '#' || line.front() == ';') continue;
            auto low = to_lower_ascii(line.substr(0, std::min<std::size_t>(line.size(), 32)));
            if (low == "client" || low.starts_with("dev tun") || low.starts_with("dev tap") ||
                low.starts_with("proto udp") || low.starts_with("proto tcp") ||
                low.starts_with("<ca>") || low.starts_with("<cert>") || low.starts_with("<key>") ||
                low.starts_with("<tls-auth>") || low.starts_with("<tls-crypt>") ||
                low.starts_with("<tls-crypt-v2>") || low.starts_with("nobind") ||
                low.starts_with("resolv-retry") || low.starts_with("auth-user-pass") ||
                low.starts_with("cipher ") || low.starts_with("data-ciphers ")) {
                ++signals;
            } else if (low.starts_with("remote ")) {
                has_remote = true;
                ++signals;
            }
            if (has_remote && signals >= 2) return true;
            if (signals >= 3) return true;
        }
        return false;
    }
}
