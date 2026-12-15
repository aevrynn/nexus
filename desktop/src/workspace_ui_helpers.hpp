// Pure Workspace v2 draft/validation/builder helpers included by workspace_ui_flow.hpp and unit-tested directly.
#pragma once

namespace desktop_ui_helpers {
    inline auto trim_ascii_ws(std::string_view sv) noexcept -> std::string_view {
        while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
        while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1);
        return sv;
    }

    inline auto join_csv(std::vector<std::string> const& items) -> std::string {
        std::string out;
        for (std::size_t i = 0; i < items.size(); ++i) {
            if (i > 0) out += ", ";
            out += items[i];
        }
        return out;
    }

    inline auto split_csv_trim(std::string_view sv) -> std::vector<std::string> {
        std::vector<std::string> out;
        while (!sv.empty()) {
            auto c = sv.find(',');
            auto tok = trim_ascii_ws(c == std::string_view::npos ? sv : sv.substr(0, c));
            sv = c == std::string_view::npos ? std::string_view{} : sv.substr(c + 1);
            if (!tok.empty()) out.emplace_back(tok);
        }
        return out;
    }

    inline auto normalize_node_transport_type(std::string_view raw) -> std::string {
        auto sv = trim_ascii_ws(raw);
        std::string out(sv.size(), '\0');
        for (std::size_t i = 0; i < sv.size(); ++i) {
            out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(sv[i])));
        }
        if (out == "tcp" || out == "raw" || out == "none") return {};
        return out;
    }

    inline auto scheme_to_protocol_name(desktop::OutboundScheme s) noexcept -> std::string_view {
        switch (s) {
        case desktop::OutboundScheme::vless: return "vless";
        case desktop::OutboundScheme::trojan: return "trojan";
        case desktop::OutboundScheme::anytls: return "anytls";
        case desktop::OutboundScheme::hysteria2: return "hysteria2";
        case desktop::OutboundScheme::tuic: return "tuic";
        case desktop::OutboundScheme::snell: return "snell";
        case desktop::OutboundScheme::shadowsocks: return "shadowsocks";
        case desktop::OutboundScheme::shadowtls: return "shadowtls";
        case desktop::OutboundScheme::ssh: return "ssh";
        case desktop::OutboundScheme::naive: return "naive";
        case desktop::OutboundScheme::http_connect: return "http";
        case desktop::OutboundScheme::tor: return "tor";
        }
        return "vless";
    }

    inline auto is_ipv4_literal(std::string_view sv) noexcept -> bool {
        if (sv.empty() || sv.size() > 15) return false;
        int parts = 0;
        std::size_t pos = 0;
        while (pos <= sv.size()) {
            auto dot = sv.find('.', pos);
            auto seg = (dot == std::string_view::npos) ? sv.substr(pos) : sv.substr(pos, dot - pos);
            if (seg.empty() || seg.size() > 3) return false;
            unsigned val = 0;
            for (char c : seg) {
                if (c < '0' || c > '9') return false;
                val = val * 10u + static_cast<unsigned>(c - '0');
            }
            if (val > 255u) return false;
            ++parts;
            if (dot == std::string_view::npos) break;
            pos = dot + 1;
        }
        return parts == 4;
    }

    inline auto is_ipv6_literal(std::string_view sv) noexcept -> bool {
        if (sv.size() < 2 || !sv.contains(':')) return false;
        for (char c : sv) {
            bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':' || c == '.';
            if (!ok) return false;
        }
        return true;
    }

    inline auto is_ip_or_cidr_rule_token(std::string_view raw) noexcept -> bool {
        auto tok = trim_ascii_ws(raw);
        if (tok.empty()) return false;
        if (tok == "private" || tok == "PRIVATE") return true;
        auto slash = tok.find('/');
        if (slash != std::string_view::npos) {
            auto addr = tok.substr(0, slash);
            auto mask = tok.substr(slash + 1);
            if (mask.empty() || mask.size() > 3) return false;
            int prefix = -1;
            auto [p, ec] = std::from_chars(mask.data(), mask.data() + mask.size(), prefix);
            if (ec != std::errc{} || p != mask.data() + mask.size()) return false;
            if (is_ipv4_literal(addr)) return prefix >= 0 && prefix <= 32;
            if (is_ipv6_literal(addr)) return prefix >= 0 && prefix <= 128;
            return false;
        }
        return is_ipv4_literal(tok) || is_ipv6_literal(tok);
    }

    inline auto is_valid_fakeip_ipv6_cidr(std::string_view raw) noexcept -> bool {
        auto tok = trim_ascii_ws(raw);
        auto slash = tok.find('/');
        if (slash == std::string_view::npos) return false;
        auto addr_sv = tok.substr(0, slash);
        auto len_sv = tok.substr(slash + 1);
        if (addr_sv.size() < 2 || addr_sv.contains('.') || len_sv.empty() || len_sv.size() > 3) return false;
        unsigned prefix = 0;
        auto [p, ec] = std::from_chars(len_sv.data(), len_sv.data() + len_sv.size(), prefix);
        if (ec != std::errc{} || p != len_sv.data() + len_sv.size() || prefix > 96) return false;
        auto dbl = addr_sv.find("::");
        if (dbl != std::string_view::npos && addr_sv.find("::", dbl + 2) != std::string_view::npos) return false;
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
            if (!parse_groups(addr_sv, left, ln) || ln != 8) return false;
            full = left;
        } else {
            if (!parse_groups(addr_sv.substr(0, dbl), left, ln)) return false;
            if (!parse_groups(addr_sv.substr(dbl + 2), right, rn)) return false;
            if (ln + rn >= 8) return false;
            for (std::size_t i = 0; i < ln; ++i) full[i] = left[i];
            for (std::size_t i = 0; i < rn; ++i) full[8 - rn + i] = right[i];
        }
        std::array<std::uint8_t, 16> net{};
        for (std::size_t i = 0; i < 8; ++i) {
            net[i * 2] = static_cast<std::uint8_t>((full[i] >> 8) & 0xffu);
            net[i * 2 + 1] = static_cast<std::uint8_t>(full[i] & 0xffu);
        }
        bool const is_ula = (prefix >= 7 && (net[0] & 0xfe) == 0xfc);
        bool const is_rfc5180 = (prefix >= 48 && net[0] == 0x20 && net[1] == 0x01 && net[2] == 0 && net[3] == 2 && net[4] == 0 && net[5] == 0);
        bool const is_rfc6666 = (prefix >= 64 && net[0] == 0x01 && net[1] == 0 && net[2] == 0 && net[3] == 0 && net[4] == 0 && net[5] == 0 && net[6] == 0 && net[7] == 0);
        if (!is_ula && !is_rfc5180 && !is_rfc6666) return false;
        for (unsigned bit = prefix; bit < 128; ++bit) {
            if (net[bit / 8] & (0x80u >> (bit % 8))) return false;
        }
        return true;
    }

    inline auto parse_host_port_literal(std::string_view raw) -> std::expected<std::pair<std::string, std::int64_t>, std::string> {
        auto sv = trim_ascii_ws(raw);
        if (sv.empty()) return std::unexpected("Empty host:port");
        std::string host;
        std::int64_t port = 443;
        if (sv.front() == '[') {
            auto close = sv.find(']');
            if (close == std::string_view::npos || close <= 1) return std::unexpected("Invalid IPv6 host");
            host = std::string(sv.substr(1, close - 1));
            auto rest = sv.substr(close + 1);
            if (!rest.empty()) {
                if (rest.front() != ':' || rest.size() == 1) return std::unexpected("Invalid IPv6 port");
                auto ps = rest.substr(1);
                auto [p, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), port);
                if (ec != std::errc{} || p != ps.data() + ps.size() || port < 1 || port > 65535)
                    return std::unexpected("Port must be 1..65535");
            }
        } else {
            auto first_colon = sv.find(':');
            auto last_colon = sv.rfind(':');
            if (first_colon != std::string_view::npos && first_colon != last_colon)
                return std::unexpected("Wrap IPv6 in [brackets]:port");
            if (last_colon != std::string_view::npos) {
                host = std::string(trim_ascii_ws(sv.substr(0, last_colon)));
                auto ps = trim_ascii_ws(sv.substr(last_colon + 1));
                auto [p, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), port);
                if (ec != std::errc{} || p != ps.data() + ps.size() || port < 1 || port > 65535)
                    return std::unexpected("Port must be 1..65535");
            } else {
                host = std::string(sv);
            }
        }
        if (host.empty()) return std::unexpected("Server host required");
        return std::pair<std::string, std::int64_t>{std::move(host), port};
    }

    inline auto parse_positive_i64_prefix(std::string_view raw) noexcept -> std::int64_t {
        auto sv = trim_ascii_ws(raw);
        if (sv.empty()) return 0;
        std::size_t end = 0;
        while (end < sv.size() && sv[end] >= '0' && sv[end] <= '9') ++end;
        if (end == 0) return 0;
        std::int64_t val = 0;
        auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + end, val);
        return (ec == std::errc{} && ptr == sv.data() + end && val > 0) ? val : 0;
    }

    inline auto active_proxy_selected_id(desktop::WorkspaceDocument const& doc) -> std::string {
        if (auto* g = desktop::canonical_proxy_group(doc); g && !g->selected_target.empty()) {
            return g->selected_target;
        }
        return doc.outbounds.empty() ? std::string{} : doc.outbounds.front().id;
    }

    inline auto set_canonical_proxy_selected(desktop::WorkspaceDocument& doc, std::string_view target_id) -> void {
        for (auto& g : doc.groups) {
            if (g.id == "grp_proxy" || g.tag == "proxy") {
                g.selected_target = std::string(target_id);
                return;
            }
        }
    }

    inline auto ensure_workspace_ready(
        desktop::WorkspaceDocument& doc,
        desktop::TelemetryStoreData& telemetry) -> bool {
        auto const prev_groups = doc.groups.size();
        auto const prev_schemes = doc.routing_schemes.size();
        desktop::ensure_workspace_v2_invariants(doc);
        auto sel = active_proxy_selected_id(doc);
        if (!sel.empty()) telemetry.active_profile_id = sel;
        return doc.groups.size() != prev_groups || doc.routing_schemes.size() != prev_schemes;
    }

    inline auto populate_outbound_from_parsed_share_link(
        desktop::OutboundItem& item,
        desktop::ParsedOutbound const& parsed) -> void {
        item.kind = "protocol";
        item.node.protocol = std::string(scheme_to_protocol_name(parsed.scheme));
        item.node.server = parsed.host;
        item.node.port = parsed.port;
        item.node.username = parsed.username;
        item.node.password = parsed.secret;
        item.node.method = parsed.method;
        item.node.flow = parsed.flow;
        item.node.encryption = parsed.vless_encryption;
        item.node.tls.enabled = parsed.tls_enabled;
        item.node.tls.sni = parsed.tls_enabled ? parsed.sni : std::string{};
        item.node.tls.fingerprint = parsed.tls_enabled ? parsed.fingerprint : std::string{};
        if (parsed.scheme == desktop::OutboundScheme::ssh) {
            if (!parsed.ssh_host_key_sha256.empty()) item.node.extra.ssh_host_key_sha256 = split_csv_trim(parsed.ssh_host_key_sha256);
        } else if (parsed.tls_enabled && !parsed.certificate_sha256.empty()) {
            item.node.tls.cert_sha256 = split_csv_trim(parsed.certificate_sha256);
        }
        item.node.tls.reality_public_key = parsed.tls_enabled ? parsed.reality_public_key : std::string{};
        item.node.tls.reality_short_id = parsed.tls_enabled ? parsed.reality_short_id : std::string{};
        item.node.tls.reality_mldsa65_verify = parsed.tls_enabled ? parsed.reality_mldsa65_verify : std::string{};
        item.node.extra.finalmask_type = parsed.finalmask_type;
        item.node.extra.finalmask_param = parsed.finalmask_param;
        item.node.transport.type = normalize_node_transport_type(parsed.transport);
        if (item.node.transport.type == "grpc") {
            item.node.transport.service_name = parsed.path;
            item.node.transport.authority = parsed.host_header;
        } else {
            item.node.transport.path = parsed.path;
            item.node.transport.host = parsed.host_header;
        }
        item.node.transport.xhttp_mode = parsed.xhttp_mode;
        if (parsed.scheme == desktop::OutboundScheme::tuic) {
            item.node.extra.tuic_congestion_control = parsed.congestion_control;
            std::string urm = parsed.udp_relay_mode;
            for (char& c : urm) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (urm == "quic") item.node.extra.tuic_udp_over_stream = true;
            else if (urm == "native") item.node.extra.tuic_udp_over_stream = false;
        }
        item.node.extra.naive_protocol = parsed.protocol;
        item.node.extra.snell_version = parsed.snell_version;
        item.node.extra.snell_mode = parsed.snell_mode;
        item.node.extra.snell_userkey = parsed.snell_userkey;
        item.node.extra.snell_obfs = parsed.obfs;
        item.node.extra.snell_obfs_host = parsed.obfs_host;
        item.node.extra.shadowtls_strict_tls13 = parsed.strict_tls13;
    }

    inline auto build_outbound_from_share_uri(
        std::string_view uri_sv,
        std::string_view sub_id,
        std::unordered_set<std::string> const& existing_ids,
        std::size_t current_count) -> std::expected<desktop::OutboundItem, std::string> {
        auto parsed = desktop::parse_share_link(trim_ascii_ws(uri_sv));
        if (!parsed) return std::unexpected(parsed.error());
        desktop::OutboundItem item{};
        item.subscription_id = sub_id.empty() ? "manual" : std::string(sub_id);
        item.kind = "protocol";
        populate_outbound_from_parsed_share_link(item, *parsed);
        item.name = parsed->tag.empty() ? (parsed->host.empty() ? ("Node-" + std::to_string(current_count + 1)) : parsed->host) : parsed->tag;
        auto base = "ob-" + desktop::sanitize_workspace_id(item.name);
        item.id = base;
        for (int n = 2; existing_ids.contains(item.id); ++n) item.id = base + "-" + std::to_string(n);
        item.tag = desktop::make_outbound_tag(item.id);
        return item;
    }

    struct UpsertSubscriptionResult {
        std::string id;
        std::string name;
        bool updated = false;
        bool is_remote = false;
    };

    inline auto upsert_subscription_v2(
        desktop::WorkspaceDocument& doc,
        std::string_view edit_id_sv,
        std::string_view name_sv,
        std::string_view kind_sv,
        std::string_view full_mode_sv,
        std::string_view url_sv,
        std::int64_t auto_min,
        std::string_view inc_sv,
        std::string_view exc_sv,
        std::string_view ua_sv,
        std::string_view detour_sv) -> std::expected<UpsertSubscriptionResult, std::string> {
        std::string edit_id(trim_ascii_ws(edit_id_sv));
        std::string name(trim_ascii_ws(name_sv));
        std::string url(trim_ascii_ws(url_sv));
        std::string kind = (trim_ascii_ws(kind_sv) == "full_config") ? "full_config" : "node_list";
        std::string full_mode = (trim_ascii_ws(full_mode_sv) == "raw_kdl") ? "raw_kdl" : "imported_graph";
        if (!url.empty()) {
            std::string lp;
            for (char c : std::string_view(url).substr(0, std::min<std::size_t>(url.size(), 8)))
                lp.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
            if (!desktop::is_safe_subscription_link(url) || (!lp.starts_with("https://") && !lp.starts_with("http://")))
                return std::unexpected("Invalid subscription URL");
        }
        if (name.empty()) name = "Sub-" + std::to_string(doc.subscriptions.size() + 1);
        auto assign_fields = [&](desktop::SubscriptionItem& s) {
            s.name = name; s.kind = kind; s.full_config_mode = full_mode; s.url = url;
            s.auto_update_minutes = std::max<std::int64_t>(0, auto_min);
            s.include_regex = std::string(trim_ascii_ws(inc_sv));
            s.exclude_regex = std::string(trim_ascii_ws(exc_sv));
            s.user_agent = std::string(trim_ascii_ws(ua_sv));
            s.default_detour_target = std::string(trim_ascii_ws(detour_sv));
        };
        if (!edit_id.empty()) {
            for (auto& s : doc.subscriptions) {
                if (s.id != edit_id) continue;
                assign_fields(s);
                return UpsertSubscriptionResult{s.id, s.name, true, !s.url.empty()};
            }
        }
        desktop::SubscriptionItem sub{};
        auto base_id = "sub-" + desktop::sanitize_workspace_id(name);
        std::unordered_set<std::string> sub_ids;
        for (auto const& s : doc.subscriptions) sub_ids.insert(s.id);
        sub.id = base_id;
        for (int n = 2; sub_ids.contains(sub.id); ++n) sub.id = base_id + "-" + std::to_string(n);
        assign_fields(sub);
        UpsertSubscriptionResult res{sub.id, sub.name, false, !sub.url.empty()};
        doc.subscriptions.push_back(std::move(sub));
        return res;
    }

    inline auto delete_subscription_safe(desktop::WorkspaceDocument& doc, std::string_view sub_id) -> std::size_t {
        if (sub_id.empty() || sub_id == "manual" || sub_id == "all") return 0;
        std::erase_if(doc.subscriptions, [&](auto const& s) { return s.id == sub_id; });
        std::size_t moved = 0;
        for (auto& ob : doc.outbounds) {
            if (ob.subscription_id == sub_id) {
                ob.subscription_id = "manual";
                ++moved;
            }
        }
        std::erase_if(doc.raw_configs, [&](auto const& rc) { return rc.subscription_id == sub_id; });
        desktop::ensure_workspace_v2_invariants(doc);
        return moved;
    }

    inline auto merge_live_latencies_to_telemetry(
        desktop::WorkspaceDocument const& doc,
        std::unordered_map<std::string, std::int64_t> const& live_ms,
        desktop::TelemetryStoreData& telemetry) -> bool {
        if (live_ms.empty()) return false;
        bool changed = false;
        auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        for (auto const& ob : doc.outbounds) {
            std::int64_t found_ms = -1;
            if (!ob.tag.empty()) {
                if (auto it = live_ms.find(ob.tag); it != live_ms.end()) found_ms = it->second;
            }
            if (found_ms <= 0 && !ob.name.empty()) {
                if (auto it = live_ms.find(ob.name); it != live_ms.end()) found_ms = it->second;
            }
            if (found_ms <= 0) {
                if (auto it = live_ms.find(ob.id); it != live_ms.end()) found_ms = it->second;
            }
            if (found_ms <= 0) continue;
            bool exists = false;
            for (auto& e : telemetry.entries) {
                if (e.profile_id == ob.id) {
                    exists = true;
                    if (e.delay_ms != found_ms) { e.delay_ms = found_ms; e.last_tested_ms = now_ms; changed = true; }
                    break;
                }
            }
            if (!exists) {
                telemetry.entries.push_back({.profile_id = ob.id, .delay_ms = found_ms, .last_tested_ms = now_ms});
                changed = true;
            }
        }
        return changed;
    }

    // Preserves advanced TLS/transport/endpoint fields not exposed as inputs in the structured node editor form.
    inline auto preserve_non_form_node_fields(desktop::NodeConfig& dst, desktop::NodeConfig const& src) -> void {
        dst.tls.ca_pem = src.tls.ca_pem;
        dst.tls.alpn = src.tls.alpn;
        dst.tls.client_cert_pem = src.tls.client_cert_pem;
        dst.tls.client_key_pem = src.tls.client_key_pem;
        if (dst.method.empty()) dst.method = src.method;
        if (dst.packet_encoding.empty() && dst.protocol != "vless" && dst.protocol != "shadowsocks")
            dst.packet_encoding = src.packet_encoding;
        dst.transport.headers = src.transport.headers;
        dst.transport.xhttp_protocol = src.transport.xhttp_protocol;
        dst.transport.grpc_idle_timeout_ms = src.transport.grpc_idle_timeout_ms;
        dst.transport.grpc_ping_timeout_ms = src.transport.grpc_ping_timeout_ms;
        dst.extra.wg_keepalive_s = src.extra.wg_keepalive_s;
        dst.extra.wg_listen_port = src.extra.wg_listen_port;
        dst.extra.wg_peers = src.extra.wg_peers;
        if (dst.protocol == "wireguard" && dst.extra.wg_peers.size() == 1) {
            auto& p0 = dst.extra.wg_peers[0];
            if (dst.server != src.server) p0.server = dst.server;
            if (dst.port != src.port && dst.port >= 0 && dst.port <= 65535) p0.port = static_cast<std::uint16_t>(dst.port);
            if (dst.extra.wg_peer_public_key != src.extra.wg_peer_public_key) p0.public_key = dst.extra.wg_peer_public_key;
            if (dst.extra.wg_preshared_key != src.extra.wg_preshared_key) p0.preshared_key = dst.extra.wg_preshared_key;
            if (dst.extra.wg_reserved != src.extra.wg_reserved) p0.reserved = dst.extra.wg_reserved;
        }
        dst.extra.snell_obfs_uri = src.extra.snell_obfs_uri;
        dst.extra.l3_udp_mapping = src.extra.l3_udp_mapping;
        dst.extra.l3_idle_timeout_s = src.extra.l3_idle_timeout_s;
        dst.extra.masque_disable_version_fallback = src.extra.masque_disable_version_fallback;
        if (dst.extra.ovpn_cipher == src.extra.ovpn_cipher) dst.extra.ovpn_data_ciphers = src.extra.ovpn_data_ciphers;
        dst.extra.ovpn_tls_auth_sha1 = src.extra.ovpn_tls_auth_sha1;
        dst.extra.ovpn_remote_random = src.extra.ovpn_remote_random;
        dst.extra.ovpn_reneg_sec = src.extra.ovpn_reneg_sec;
        dst.extra.ovpn_reneg_bytes = src.extra.ovpn_reneg_bytes;
        dst.extra.ovpn_reneg_pkts = src.extra.ovpn_reneg_pkts;
        dst.extra.ovpn_keepalive_s = src.extra.ovpn_keepalive_s;
        dst.extra.ovpn_keepalive_timeout_s = src.extra.ovpn_keepalive_timeout_s;
        dst.extra.ovpn_explicit_exit_notify = src.extra.ovpn_explicit_exit_notify;
        if (dst.server == src.server && dst.port == src.port && dst.extra.ovpn_transport == src.extra.ovpn_transport) {
            dst.extra.ovpn_remotes = src.extra.ovpn_remotes;
        } else if (src.extra.ovpn_remotes.size() > 1) {
            dst.extra.ovpn_remotes = src.extra.ovpn_remotes;
            dst.extra.ovpn_remotes[0] = dst.server + ":" + std::to_string(dst.port) + ":" + dst.extra.ovpn_transport;
        }
        dst.extra.ovpn_pull_filters = src.extra.ovpn_pull_filters;
        dst.extra.oc_user_agent = src.extra.oc_user_agent;
    }
    // Extracts the first directly probeable domain from a routing rule match expression (empty for IP/CIDR/regex/geosite).
    inline auto extract_rule_probe_domain(std::string_view raw) -> std::string {
        for (auto const& part : split_csv_trim(raw)) {
            std::string low;
            low.reserve(part.size());
            for (unsigned char c : part) low.push_back(static_cast<char>(std::tolower(c)));
            std::string_view sv(low);
            for (std::string_view pfx : {"domain_suffix:", "domain-suffix:", "domain_full:", "domain-full:",
                                         "domain:", "suffix:", "full:"}) {
                if (sv.starts_with(pfx)) { sv.remove_prefix(pfx.size()); break; }
            }
            while (!sv.empty() && sv.front() == '.') sv.remove_prefix(1);
            while (!sv.empty() && sv.back() == '.') sv.remove_suffix(1);
            if (sv.size() < 4 || sv.size() > 253 || sv.contains("..")) continue;
            auto dot = sv.find('.');
            if (dot == std::string_view::npos || dot == 0 || dot + 2 > sv.size()) continue;
            bool ok = true;
            for (unsigned char c : sv) {
                if (!(std::isalnum(c) || c == '-' || c == '.')) { ok = false; break; }
            }
            if (!ok || is_ipv4_literal(sv)) continue;
            auto tld = sv.substr(sv.rfind('.') + 1);
            if (tld.size() < 2) continue;
            bool has_alpha = false;
            for (unsigned char c : tld) if (std::isalpha(c)) { has_alpha = true; break; }
            if (has_alpha) return std::string(sv);
        }
        return {};
    }
}

#include "workspace_form_builders.hpp"
