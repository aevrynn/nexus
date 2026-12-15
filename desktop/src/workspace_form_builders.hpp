// Structured UI modal form builders (Workspace v2 OutboundItem, Route Rule, DNS Rule, Subscription decode).
#pragma once

namespace desktop_ui_helpers {
    struct OutboundFormDraft {
        std::string edit_id;
        std::string sub_id = "manual";
        std::string proto = "vless";
        std::string tag, host, port = "443", secret, uuid_str, username, flow, encryption, packet_encoding = "xudp";
        std::string detour_target;
        std::string hy2_ports, hy2_hop_interval, hy2_salamander, hy2_up_mbps, hy2_down_mbps;
        std::string tuic_cc = "bbr";
        bool tuic_udp_over_stream = false;
        std::string ss_method = "2022-blake3-aes-128-gcm";
        int snell_ver = 4;
        std::string snell_mode = "default", snell_obfs = "none", snell_obfs_host, snell_userkey;
        bool shadowtls_strict_tls13 = true;
        std::string naive_proto = "h2", ssh_host_sha, ssh_private_key_passphrase, ssh_client_version;
        std::string wg_peer_pbk, wg_psk, wg_local_cidr, wg_reserved, wg_mtu = "1420";
        std::string masque_mode = "connect-udp", masque_path, masque_local_cidr;
        std::string masque_authority, masque_version = "3", masque_remote_public_key, masque_advertise_routes, masque_mtu;
        bool endpoint_system = false, endpoint_on_demand = false;
        std::string endpoint_interface_name;
        std::string ts_control_url, ts_auth_key, ts_state_dir, ts_hostname, ts_exit_node, ts_advertise_routes;
        bool ts_ephemeral = false, ts_accept_routes = false, ts_exit_node_allow_lan = false;
        std::string ovpn_transport = "udp", ovpn_cipher, ovpn_tls_auth_mode, ovpn_key_direction;
        std::string ovpn_mtu, ovpn_mss_fix, ovpn_static_key_pem;
        bool ovpn_route_no_pull = false;
        std::string oc_group, oc_cookie, oc_token_mode, oc_token_secret, oc_mtu;
        bool oc_dtls = true;
        bool tls_enabled = true;
        std::string sni, fingerprint = "chrome", key_exchange = "default", cert_sha256;
        bool use_reality = false;
        std::string reality_pbk, reality_sid, reality_mldsa65_verify, finalmask_type, finalmask_param;
        bool client_hello_fragment = false, tls_fragment = false, ech_dns = false;
        std::string ech_config, ech_query_sni, transport = "tcp", transport_path, transport_host, xhttp_mode = "auto";
        std::string ws_max_early_data, ws_early_data_header;
        bool grpc_permit_without_stream = false;
        bool mux_enabled = false;
        std::string mux_proto = "smux-v2", mux_max_conns;
        bool mux_padding = false;
    };

    inline auto decode_base64_flexible(std::string_view in) -> std::optional<std::string> {
        static constexpr std::string_view kTable =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        std::uint32_t acc = 0;
        int bits = 0;
        for (char ch : in) {
            if (ch == '=' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') continue;
            char mapped = ch == '-' ? '+' : (ch == '_' ? '/' : ch);
            auto pos = kTable.find(mapped);
            if (pos == std::string_view::npos) return std::nullopt;
            acc = (acc << 6) | static_cast<std::uint32_t>(pos);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.push_back(static_cast<char>((acc >> bits) & 0xffu));
            }
        }
        return out;
    }

    inline auto decode_subscription_lines(std::string_view raw) -> std::vector<std::string> {
        auto sv = trim_ascii_ws(raw);
        if (sv.empty()) return {};
        std::string decoded_buf;
        if (!sv.contains("://")) {
            if (auto dec = decode_base64_flexible(sv); dec && dec->contains("://")) {
                decoded_buf = std::move(*dec);
                sv = decoded_buf;
            }
        }
        std::vector<std::string> lines;
        while (!sv.empty()) {
            auto nl = sv.find('\n');
            auto ln = trim_ascii_ws(nl == std::string_view::npos ? sv : sv.substr(0, nl));
            sv = nl == std::string_view::npos ? std::string_view{} : sv.substr(nl + 1);
            if (!ln.empty() && !ln.starts_with('#') && !ln.starts_with("//")) lines.emplace_back(ln);
        }
        return lines;
    }

    inline auto format_hosts_csv(std::vector<std::pair<std::string, std::string>> const& hosts) -> std::string {
        std::string out;
        for (std::size_t i = 0; i < hosts.size(); ++i) {
            if (i > 0) out += "; ";
            out += hosts[i].first + "=" + hosts[i].second;
        }
        return out;
    }

    inline auto parse_hosts_csv(std::string_view sv) -> std::vector<std::pair<std::string, std::string>> {
        std::vector<std::pair<std::string, std::string>> out;
        bool const has_delim = sv.contains(';') || sv.contains('\n');
        auto push_entry = [&](std::string_view tok) {
            auto eq = tok.find('=');
            if (eq == std::string_view::npos) return;
            auto k = trim_ascii_ws(tok.substr(0, eq));
            auto v = trim_ascii_ws(tok.substr(eq + 1));
            if (!k.empty() && !v.empty()) out.emplace_back(std::string(k), std::string(v));
        };
        if (has_delim) {
            while (!sv.empty()) {
                auto pos = sv.find_first_of(";\n");
                push_entry(trim_ascii_ws(pos == std::string_view::npos ? sv : sv.substr(0, pos)));
                sv = pos == std::string_view::npos ? std::string_view{} : sv.substr(pos + 1);
            }
            return out;
        }
        for (auto const& tok : split_csv_trim(sv)) {
            if (tok.contains('=')) push_entry(tok);
            else if (!out.empty()) out.back().second += ", " + tok;
        }
        return out;
    }

    inline auto build_outbound_from_form(
        OutboundFormDraft const& d,
        std::unordered_set<std::string> const& existing_ids,
        std::size_t current_count) -> std::expected<desktop::OutboundItem, std::string> {
        auto proto = std::string(trim_ascii_ws(d.proto));
        auto host = std::string(trim_ascii_ws(d.host));
        auto port_sv = trim_ascii_ws(d.port);
        if (proto.empty()) proto = "vless";
        if (proto == "http-connect") proto = "http";
        if (proto == "tor") {
            if (host.empty()) host = "127.0.0.1";
            if (port_sv.empty()) port_sv = "9050";
        }
        bool const host_optional = (proto == "tailscale");
        if (!host_optional && host.empty()) return std::unexpected("Host required");
        std::int64_t port = 443;
        if (!host_optional || !port_sv.empty()) {
            auto [ptr, ec] = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), port);
            if (ec != std::errc{} || ptr != port_sv.data() + port_sv.size() || port < 1 || port > 65535) {
                return std::unexpected("Port must be 1..65535");
            }
        }

        auto secret = std::string(trim_ascii_ws(d.secret));
        auto uuid_s = std::string(trim_ascii_ws(d.uuid_str));
        auto user = std::string(trim_ascii_ws(d.username));
        if (proto == "vless" && secret.empty()) return std::unexpected("UUID required");
        if ((proto == "trojan" || proto == "anytls" || proto == "hysteria2" || proto == "shadowtls") && secret.empty())
            return std::unexpected("Password required");
        if (proto == "shadowsocks" && secret.empty()) return std::unexpected("Key required");
        if (proto == "snell" && secret.empty()) return std::unexpected("PSK required");
        if (proto == "tuic" && (uuid_s.empty() || secret.empty())) return std::unexpected("UUID & password required");
        if (proto == "naive" && (user.empty() || secret.empty())) return std::unexpected("Username & password required");
        if (proto == "ssh" && (user.empty() || secret.empty() || trim_ascii_ws(d.ssh_host_sha).empty()))
            return std::unexpected("SSH host SHA-256 required");
        if (proto == "wireguard" && (secret.empty() || trim_ascii_ws(d.wg_peer_pbk).empty()))
            return std::unexpected("WireGuard keys required");

        desktop::OutboundItem item{};
        auto sub = trim_ascii_ws(d.sub_id);
        item.subscription_id = sub.empty() ? "manual" : std::string(sub);
        item.kind = "protocol";
        item.detour_target = std::string(trim_ascii_ws(d.detour_target));
        std::string name(trim_ascii_ws(d.tag));
        if (name.empty()) name = proto + "-" + std::to_string(current_count + 1);
        item.name = name;
        auto edit_id = trim_ascii_ws(d.edit_id);
        if (!edit_id.empty()) {
            item.id = std::string(edit_id);
        } else {
            auto base = "ob-" + desktop::sanitize_workspace_id(name);
            item.id = base;
            for (int n = 2; existing_ids.contains(item.id); ++n) item.id = base + "-" + std::to_string(n);
        }
        item.tag = desktop::make_outbound_tag(item.id);

        auto& n = item.node;
        n.protocol = proto;
        n.server = host;
        n.port = port;
        n.username = (proto == "tuic") ? uuid_s : user;
        n.password = secret;
        if (proto == "shadowsocks") {
            n.method = std::string(trim_ascii_ws(d.ss_method));
            if (auto pe = trim_ascii_ws(d.packet_encoding); pe == "v2" || pe == "native") n.packet_encoding = std::string(pe);
        }
        if (proto == "vless") {
            if (d.flow != "none") n.flow = std::string(trim_ascii_ws(d.flow));
            if (auto enc = trim_ascii_ws(d.encryption); !enc.empty() && enc != "none") n.encryption = std::string(enc);
            if (auto pe = trim_ascii_ws(d.packet_encoding); !pe.empty() && pe != "none") n.packet_encoding = std::string(pe);
        }
        bool const supports_tls = proto != "shadowsocks" && proto != "snell" && proto != "ssh" &&
                                  proto != "wireguard" && proto != "socks5" && proto != "tor" && proto != "tailscale";
        bool const tls_optional = proto == "http" || proto == "vless";
        bool const has_tls = supports_tls && (!tls_optional || d.tls_enabled);
        bool const has_transport = proto == "vless" || proto == "trojan" || proto == "anytls";
        bool const can_ech = has_tls && proto != "shadowtls" && proto != "openvpn-client" && proto != "openconnect";
        bool const can_frag = has_tls && proto != "hysteria2" && proto != "tuic" && proto != "masque" &&
                              proto != "masque-client" && !(proto == "naive" && trim_ascii_ws(d.naive_proto) == "h3");
        if (has_tls) {
            n.tls.enabled = true; n.tls.sni = std::string(trim_ascii_ws(d.sni));
            if (d.fingerprint != "default" && !trim_ascii_ws(d.fingerprint).empty()) n.tls.fingerprint = std::string(trim_ascii_ws(d.fingerprint));
            if (d.key_exchange != "default" && !trim_ascii_ws(d.key_exchange).empty()) n.tls.key_exchange = std::string(trim_ascii_ws(d.key_exchange));
            if (auto pin = trim_ascii_ws(d.cert_sha256); !pin.empty()) n.tls.cert_sha256 = split_csv_trim(pin);
            if (proto == "vless" && d.use_reality && !trim_ascii_ws(d.reality_pbk).empty()) {
                n.tls.reality_public_key = std::string(trim_ascii_ws(d.reality_pbk));
                n.tls.reality_short_id = std::string(trim_ascii_ws(d.reality_sid));
                n.tls.reality_mldsa65_verify = std::string(trim_ascii_ws(d.reality_mldsa65_verify));
            }
            if (can_frag) { n.tls.fragment = d.client_hello_fragment; n.tls.record_fragment = d.tls_fragment; }
            if (can_ech && d.ech_dns) {
                n.tls.ech_config = std::string(trim_ascii_ws(d.ech_config));
                n.tls.ech_mode = n.tls.ech_config.empty() ? "dns" : "config";
                n.tls.ech_query_server_name = std::string(trim_ascii_ws(d.ech_query_sni));
            }
        }
        if (has_transport) {
            n.transport.type = normalize_node_transport_type(d.transport);
            if (n.transport.type == "xhttp" && proto != "vless") n.transport.type.clear();
            if (n.transport.type == "grpc") {
                n.transport.service_name = std::string(trim_ascii_ws(d.transport_path));
                n.transport.authority = std::string(trim_ascii_ws(d.transport_host));
                n.transport.grpc_permit_without_stream = d.grpc_permit_without_stream;
            } else if (!n.transport.type.empty()) {
                n.transport.path = std::string(trim_ascii_ws(d.transport_path));
                n.transport.host = std::string(trim_ascii_ws(d.transport_host));
                if (n.transport.type == "xhttp") n.transport.xhttp_mode = std::string(trim_ascii_ws(d.xhttp_mode));
                if (n.transport.type == "websocket") {
                    n.transport.max_early_data = parse_positive_i64_prefix(d.ws_max_early_data);
                    n.transport.early_data_header_name = std::string(trim_ascii_ws(d.ws_early_data_header));
                }
            }
        }
        if (d.mux_enabled && (proto == "vless" || proto == "trojan" || proto == "shadowsocks" || proto == "snell")) {
            n.multiplex.enabled = true;
            n.multiplex.protocol = std::string(trim_ascii_ws(d.mux_proto));
            n.multiplex.max_connections = parse_positive_i64_prefix(d.mux_max_conns);
            n.multiplex.padding = d.mux_padding;
        }
        if (proto == "hysteria2") {
            n.extra.hy2_ports = std::string(trim_ascii_ws(d.hy2_ports));
            n.extra.hy2_hop_interval_ms = parse_positive_i64_prefix(d.hy2_hop_interval);
            n.extra.hy2_salamander_password = std::string(trim_ascii_ws(d.hy2_salamander));
            n.extra.hy2_up_mbps = parse_positive_i64_prefix(d.hy2_up_mbps);
            n.extra.hy2_down_mbps = parse_positive_i64_prefix(d.hy2_down_mbps);
        } else if (proto == "tuic") {
            auto cc = std::string(trim_ascii_ws(d.tuic_cc));
            if (cc == "new_reno") cc = "reno";
            n.extra.tuic_congestion_control = std::move(cc);
            n.extra.tuic_udp_over_stream = d.tuic_udp_over_stream;
        } else if (proto == "wireguard") {
            n.extra.wg_peer_public_key = std::string(trim_ascii_ws(d.wg_peer_pbk));
            n.extra.wg_preshared_key = std::string(trim_ascii_ws(d.wg_psk));
            n.extra.wg_local_addresses = split_csv_trim(d.wg_local_cidr);
            if (n.extra.wg_local_addresses.empty()) n.extra.wg_local_addresses.emplace_back("10.0.0.2/32");
            n.extra.wg_reserved = std::string(trim_ascii_ws(d.wg_reserved));
            n.extra.wg_mtu = parse_positive_i64_prefix(d.wg_mtu);
            if (n.extra.wg_mtu <= 0) n.extra.wg_mtu = 1420;
        } else if (proto == "masque" || proto == "masque-client") {
            n.extra.masque_mode = proto == "masque-client" ? std::string("connect-ip") : std::string(trim_ascii_ws(d.masque_mode));
            if (n.extra.masque_mode.empty()) n.extra.masque_mode = "connect-udp";
            n.extra.masque_path = std::string(trim_ascii_ws(d.masque_path));
            n.extra.masque_local_addresses = split_csv_trim(d.masque_local_cidr);
            n.extra.masque_authority = std::string(trim_ascii_ws(d.masque_authority));
            auto mv = parse_positive_i64_prefix(d.masque_version);
            n.extra.masque_version = mv > 0 ? mv : 3;
            n.extra.masque_remote_public_key = std::string(trim_ascii_ws(d.masque_remote_public_key));
            n.extra.masque_advertise_routes = split_csv_trim(d.masque_advertise_routes);
            n.extra.masque_mtu = parse_positive_i64_prefix(d.masque_mtu);
        } else if (proto == "snell") {
            n.extra.snell_version = (d.snell_ver == 6) ? 6 : 4;
            if (n.extra.snell_version == 6) {
                auto sm = std::string(trim_ascii_ws(d.snell_mode));
                if (sm == "default" || sm == "unshaped" || sm == "unsafe-raw") n.extra.snell_mode = std::move(sm);
                n.extra.snell_userkey = std::string(trim_ascii_ws(d.snell_userkey));
            } else if (d.snell_obfs == "http" || d.snell_obfs == "tls") {
                n.extra.snell_obfs = d.snell_obfs;
                n.extra.snell_obfs_host = std::string(trim_ascii_ws(d.snell_obfs_host));
            }
        } else if (proto == "shadowtls") {
            n.extra.shadowtls_strict_tls13 = d.shadowtls_strict_tls13;
        } else if (proto == "tailscale") {
            n.extra.ts_control_url = std::string(trim_ascii_ws(d.ts_control_url));
            n.extra.ts_auth_key = std::string(trim_ascii_ws(d.ts_auth_key));
            n.extra.ts_state_dir = std::string(trim_ascii_ws(d.ts_state_dir));
            n.extra.ts_hostname = std::string(trim_ascii_ws(d.ts_hostname));
            n.extra.ts_ephemeral = d.ts_ephemeral;
            n.extra.ts_accept_routes = d.ts_accept_routes;
            n.extra.ts_exit_node = std::string(trim_ascii_ws(d.ts_exit_node));
            n.extra.ts_exit_node_allow_lan = d.ts_exit_node_allow_lan;
            n.extra.ts_advertise_routes = split_csv_trim(d.ts_advertise_routes);
        } else if (proto == "openvpn-client") {
            n.extra.ovpn_transport = (trim_ascii_ws(d.ovpn_transport) == "tcp") ? "tcp" : "udp";
            n.extra.ovpn_cipher = std::string(trim_ascii_ws(d.ovpn_cipher));
            auto mode = std::string(trim_ascii_ws(d.ovpn_tls_auth_mode));
            if (mode != "none") n.extra.ovpn_tls_auth_mode = std::move(mode);
            n.extra.ovpn_static_key_pem = std::string(trim_ascii_ws(d.ovpn_static_key_pem));
            if (auto kd_sv = trim_ascii_ws(d.ovpn_key_direction); !kd_sv.empty()) {
                std::int64_t kd = 0;
                auto [p, e] = std::from_chars(kd_sv.data(), kd_sv.data() + kd_sv.size(), kd);
                if (e == std::errc{} && p == kd_sv.data() + kd_sv.size() && (kd == -1 || kd == 0 || kd == 1)) {
                    n.extra.ovpn_key_direction = kd;
                }
            }
            n.extra.ovpn_mtu = parse_positive_i64_prefix(d.ovpn_mtu);
            n.extra.ovpn_mss_fix = parse_positive_i64_prefix(d.ovpn_mss_fix);
            n.extra.ovpn_route_no_pull = d.ovpn_route_no_pull;
        } else if (proto == "openconnect") {
            n.extra.oc_group = std::string(trim_ascii_ws(d.oc_group));
            n.extra.oc_cookie = std::string(trim_ascii_ws(d.oc_cookie));
            n.extra.oc_token_mode = std::string(trim_ascii_ws(d.oc_token_mode));
            n.extra.oc_token_secret = std::string(trim_ascii_ws(d.oc_token_secret));
            n.extra.oc_dtls = d.oc_dtls;
            n.extra.oc_mtu = parse_positive_i64_prefix(d.oc_mtu);
        } else if (proto == "naive") {
            n.extra.naive_protocol = std::string(trim_ascii_ws(d.naive_proto));
        } else if (proto == "ssh") {
            n.extra.ssh_host_key_sha256 = split_csv_trim(d.ssh_host_sha);
            n.extra.ssh_private_key_passphrase = std::string(trim_ascii_ws(d.ssh_private_key_passphrase));
            n.extra.ssh_client_version = std::string(trim_ascii_ws(d.ssh_client_version));
        }
        if (proto == "vless" || proto == "trojan" || proto == "anytls" || proto == "tuic") {
            if (auto fm = trim_ascii_ws(d.finalmask_type); !fm.empty() && fm != "none") { n.extra.finalmask_type = std::string(fm); n.extra.finalmask_param = std::string(trim_ascii_ws(d.finalmask_param)); }
        }
        bool const is_l3_ep = proto == "wireguard" || proto == "tailscale" || proto == "openvpn-client" ||
                              proto == "openconnect" || proto == "masque-client" ||
                              (proto == "masque" && n.extra.masque_mode == "connect-ip");
        if (is_l3_ep) {
            n.extra.endpoint_system = d.endpoint_system;
            n.extra.endpoint_interface_name = std::string(trim_ascii_ws(d.endpoint_interface_name));
            n.extra.endpoint_on_demand = d.endpoint_system && (proto == "openvpn-client" || proto == "openconnect")
                ? false : d.endpoint_on_demand;
        }
        return item;
    }

    // Updates an existing outbound from the structured editor without stripping custom_kdl or non-form TLS/auth fields.
    inline auto apply_outbound_form_edit(
        desktop::OutboundItem& existing,
        OutboundFormDraft const& form,
        std::unordered_set<std::string> const& existing_ids,
        std::size_t current_count,
        bool is_en = true) -> std::expected<std::string, std::string> {
        if (existing.kind == "custom_kdl" && !existing.custom_kdl.empty()) {
            auto norm_proto = [](std::string_view p) -> std::string {
                auto sv = trim_ascii_ws(p);
                if (sv.empty()) return "vless";
                if (sv == "http-connect") return "http";
                return std::string(sv);
            };
            auto norm_ovpn_tr = [](std::string_view v) -> std::string_view {
                auto sv = trim_ascii_ws(v);
                return sv.empty() ? std::string_view("udp") : sv;
            };
            auto norm_ovpn_mode = [](std::string_view v) -> std::string_view {
                auto sv = trim_ascii_ws(v);
                return sv.empty() ? std::string_view("none") : sv;
            };
            auto const& n = existing.node;
            std::string const exp_proto = norm_proto(n.protocol);
            std::string const exp_port = std::to_string(n.port);
            bool const structural_changed =
                norm_proto(form.proto) != exp_proto ||
                trim_ascii_ws(form.host) != n.server ||
                trim_ascii_ws(form.port) != exp_port ||
                trim_ascii_ws(form.secret) != n.password ||
                trim_ascii_ws(form.username) != n.username ||
                trim_ascii_ws(form.sni) != n.tls.sni ||
                trim_ascii_ws(form.ovpn_static_key_pem) != n.extra.ovpn_static_key_pem ||
                trim_ascii_ws(form.ovpn_cipher) != n.extra.ovpn_cipher ||
                norm_ovpn_tr(form.ovpn_transport) != norm_ovpn_tr(n.extra.ovpn_transport) ||
                norm_ovpn_mode(form.ovpn_tls_auth_mode) != norm_ovpn_mode(n.extra.ovpn_tls_auth_mode) ||
                form.ovpn_route_no_pull != n.extra.ovpn_route_no_pull ||
                form.endpoint_system != n.extra.endpoint_system ||
                form.endpoint_on_demand != n.extra.endpoint_on_demand ||
                trim_ascii_ws(form.endpoint_interface_name) != n.extra.endpoint_interface_name;
            if (structural_changed) {
                return std::unexpected(is_en
                    ? "Imported custom outbound: edit name, subscription, or detour only, or manage it in Settings → Advanced"
                    : "已导入的自定义出站仅支持修改名称、订阅或前置出站，如需修改请在「设置 → 高级」中编辑");
            }
            if (auto nm = trim_ascii_ws(form.tag); !nm.empty()) existing.name = std::string(nm);
            auto sub = trim_ascii_ws(form.sub_id);
            existing.subscription_id = sub.empty() ? "manual" : std::string(sub);
            existing.detour_target = std::string(trim_ascii_ws(form.detour_target));
            return existing.name;
        }
        auto built = build_outbound_from_form(form, existing_ids, current_count);
        if (!built) return std::unexpected(built.error());
        built->tag = existing.tag.empty() ? desktop::make_outbound_tag(existing.id) : existing.tag;
        built->pinned = existing.pinned;
        built->sort_order = existing.sort_order;
        if (built->node.protocol == existing.node.protocol) {
            preserve_non_form_node_fields(built->node, existing.node);
        }
        existing = std::move(*built);
        return existing.name;
    }

    struct RouteRuleConditionDraft { std::string kind; std::string value; };

    struct RouteRuleFormDraft {
        bool use_rule_set = false;
        std::string rule_set_name;
        std::vector<RouteRuleConditionDraft> conditions;
        std::string action_kind = "route";
        std::string target_outbound = "grp_proxy";
        bool tls_fragment = false;
    };

    inline auto append_domain_condition(desktop::RoutingRule& r, std::string_view kind, std::string_view val) -> void {
        if (kind == "domain") r.domains.push_back("full:" + std::string(val));
        else if (kind == "domain-keyword") r.domains.push_back("keyword:" + std::string(val));
        else if (kind == "domain-regex") r.domains.push_back("regexp:" + std::string(val));
        else if (kind == "domain-wildcard") r.domains.push_back(val.starts_with("*.") ? std::string(val) : "*." + std::string(val));
        else r.domains.emplace_back(val);
    }

    inline auto build_routing_rule_from_draft(
        RouteRuleFormDraft const& d,
        desktop::WorkspaceDocument const& doc,
        std::size_t current_rule_count) -> std::expected<desktop::RoutingRule, std::string> {
        desktop::RoutingRule r{};
        r.id = "r-" + std::to_string(current_rule_count + 1);
        r.scope = "routing_only";
        r.tls_fragment = d.tls_fragment;

        if (d.use_rule_set) {
            auto rs = trim_ascii_ws(d.rule_set_name);
            if (rs.empty()) return std::unexpected("Rule-set name required");
            r.rule_sets.emplace_back(rs);
        } else {
            for (auto const& c : d.conditions) {
                auto k = trim_ascii_ws(c.kind);
                auto v = trim_ascii_ws(c.value);
                if (k == "ip-is-private") { r.ips.emplace_back("private"); continue; }
                if (v.empty()) continue;
                if (k == "domain-suffix" || k == "domain" || k == "domain-keyword" || k == "domain-wildcard" || k == "domain-regex")
                    append_domain_condition(r, k, v);
                else if (k == "ip-cidr") r.ips.emplace_back(v);
                else if (k == "source-ip-cidr") r.source_ips.emplace_back(v);
                else if (k == "port" || k == "port-range") r.ports.emplace_back(v);
                else if (k == "network") r.networks.emplace_back(v);
                else if (k == "protocol") r.protocols.emplace_back(v);
                else if (k == "process-name" || k == "process-path") r.desktop_process.emplace_back(v);
                else if (k == "rule-set") r.rule_sets.emplace_back(v);
            }
            if (r.domains.empty() && r.ips.empty() && r.source_ips.empty() && r.rule_sets.empty() &&
                r.ports.empty() && r.networks.empty() && r.protocols.empty() && r.desktop_process.empty()) {
                return std::unexpected("Match condition required");
            }
        }

        auto act = trim_ascii_ws(d.action_kind);
        auto tgt = trim_ascii_ws(d.target_outbound);
        if (act == "reject" || act == "block") r.target = "block";
        else if (act == "bypass" || tgt == "direct") r.target = "direct";
        else if (tgt.empty() || tgt == "proxy" || tgt == "grp_proxy") r.target = "grp_proxy";
        else if (auto* g = desktop::find_group(doc, tgt)) r.target = g->id;
        else if (auto* o = desktop::find_outbound(doc, tgt)) r.target = o->id;
        else {
            for (auto const& g : doc.groups) if (g.name == tgt) { r.target = g.id; break; }
            if (r.target.empty()) {
                for (auto const& o : doc.outbounds) if (o.name == tgt) { r.target = o.id; break; }
            }
            if (r.target.empty()) r.target = "grp_proxy";
        }
        return r;
    }

    struct DnsRuleFormDraft {
        std::string match_kind = "domain-suffix";
        std::string match_value;
        std::string action_kind = "direct";
        std::string target_server = "direct";
    };

    inline auto build_dns_rule_from_draft(
        DnsRuleFormDraft const& d,
        std::size_t current_rule_count) -> std::expected<desktop::RoutingRule, std::string> {
        auto k = trim_ascii_ws(d.match_kind);
        auto v = trim_ascii_ws(d.match_value);
        if (v.empty()) return std::unexpected("DNS match required");
        desktop::RoutingRule r{};
        r.id = "dns-" + std::to_string(current_rule_count + 1);
        r.scope = "dns_only";
        if (k == "rule-set") r.rule_sets.emplace_back(v);
        else append_domain_condition(r, k, v);

        auto act = trim_ascii_ws(d.action_kind);
        auto srv = trim_ascii_ws(d.target_server);
        if (act == "block" || act == "reject") r.target = "block";
        else if (act == "direct" || srv == "direct" || srv == "local") r.target = "direct";
        else r.target = "grp_proxy";
        return r;
    }
}
