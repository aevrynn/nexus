// Modern sing-box v1.15 TLS, endpoints[], dns.servers[] and http_clients[] parsers.
module provider;
import std;
import :detail;

namespace provider::detail {
    namespace {
        auto sb_get_str(JsonVal const& ob, std::string_view key) -> std::string {
            auto const* v = ob.get(key);
            return v ? v->as_str() : std::string{};
        }

        auto sb_valid_port(JsonVal const* v) -> std::optional<std::uint16_t> {
            auto iv = v ? v->as_int() : std::nullopt;
            return (iv && *iv > 0 && *iv <= 65535) ? std::optional(static_cast<std::uint16_t>(*iv)) : std::nullopt;
        }

        auto sb_domain_resolver_exact(JsonVal const& ob,
                                      std::unordered_map<std::string, std::string> const& dns_raw_to_tag) -> std::string {
            auto const* dr = ob.get("domain_resolver");
            if (!dr || dr->kind == JsonVal::Kind::null_v) return {};
            std::string raw;
            if (dr->kind == JsonVal::Kind::str_v) raw = dr->sval;
            else if (dr->kind == JsonVal::Kind::obj_v) raw = sb_get_str(*dr, "server");
            if (raw.empty()) return {};
            if (auto it = dns_raw_to_tag.find(raw); it != dns_raw_to_tag.end()) return it->second;
            return sanitize_tag(raw, {});
        }

        auto sb_domain_resolver(JsonVal const& ob) -> std::string {
            auto const* dr = ob.get("domain_resolver");
            if (!dr || dr->kind == JsonVal::Kind::null_v) return {};
            if (dr->kind == JsonVal::Kind::str_v) return sanitize_tag(dr->sval, {});
            if (dr->kind == JsonVal::Kind::obj_v) return sanitize_tag(sb_get_str(*dr, "server"), {});
            return {};
        }

        auto sb_assigned_tag(JsonVal const& ob, std::string_view fallback,
                             SingboxTargetRegistry const& targets) -> std::string {
            if (auto const* tv = ob.get("tag"); tv && tv->kind == JsonVal::Kind::str_v && !tv->sval.empty()) {
                if (auto it = targets.raw_to_kdl_tag.find(tv->sval); it != targets.raw_to_kdl_tag.end())
                    return it->second;
            }
            return sanitize_tag(clean_display_name(sb_get_str(ob, "tag")), fallback);
        }

        auto parse_l3_idle_timeout_s(JsonVal const& v) -> std::expected<std::uint32_t, std::string> {
            if (v.kind == JsonVal::Kind::int_v) {
                if (v.ival < 10 || v.ival > 86400)
                    return std::unexpected("endpoint idle_timeout_s must be in 10..86400");
                return static_cast<std::uint32_t>(v.ival);
            }
            if (v.kind == JsonVal::Kind::str_v) {
                auto s = trim(v.sval);
                std::int64_t num = 0;
                auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), num);
                if (ec != std::errc{} || num <= 0)
                    return std::unexpected("invalid endpoint idle_timeout_s value '" + v.sval + "'");
                auto unit = lower_ascii(trim(s.substr(static_cast<std::size_t>(ptr - s.data()))));
                std::int64_t mult = 1;
                if (unit.empty() || unit == "s" || unit == "sec") mult = 1;
                else if (unit == "m" || unit == "min") mult = 60;
                else if (unit == "h" || unit == "hr") mult = 3600;
                else return std::unexpected("unsupported endpoint idle_timeout unit '" + v.sval + "'");
                if (num > 86400 / mult || num * mult < 10 || num * mult > 86400)
                    return std::unexpected("endpoint idle_timeout_s must be in 10..86400");
                return static_cast<std::uint32_t>(num * mult);
            }
            return std::unexpected("invalid endpoint idle_timeout_s type");
        }
    }

    auto sb_join_str_or_array(JsonVal const* val, char sep) -> std::string {
        if (!val) return {};
        if (val->kind == JsonVal::Kind::str_v) return val->sval;
        if (val->kind == JsonVal::Kind::arr_v) {
            std::string out;
            for (auto const& item : val->arr) {
                auto s = item.as_str();
                if (s.empty()) continue;
                if (!out.empty()) out.push_back(sep);
                out.append(s);
            }
            return out;
        }
        return {};
    }

    auto sb_append_pin_list(JsonVal const* val, std::vector<std::string>& out, std::string_view field)
        -> std::expected<void, std::string> {
        if (!val || val->kind == JsonVal::Kind::null_v) return {};
        if (val->kind == JsonVal::Kind::str_v) {
            if (!val->sval.empty()) out.push_back(val->sval);
            return {};
        }
        if (val->kind == JsonVal::Kind::arr_v) {
            for (auto const& item : val->arr) {
                if (item.kind != JsonVal::Kind::str_v || item.sval.empty())
                    return std::unexpected("invalid " + std::string(field) + " entry");
                out.push_back(item.sval);
            }
            return {};
        }
        return std::unexpected("invalid " + std::string(field) + " type");
    }

    auto parse_singbox_tls_block(JsonVal const& ob, ParsedProxy& p, bool allow_external_files) -> std::expected<void, std::string> {
        auto* tls = ob.get("tls");
        if (!tls || tls->kind == JsonVal::Kind::null_v) {
            if (p.tls_enabled && p.sni.empty()) p.sni = p.host;
            return {};
        }
        if (tls->kind != JsonVal::Kind::obj_v) return std::unexpected("invalid tls block on " + p.tag);
        if (auto* en = tls->get("enabled")) p.tls_enabled = en->as_bool(true);
        if (p.protocol == ProxyProtocol::socks5 && p.tls_enabled)
            return std::unexpected("TLS over SOCKS5 is not supported: " + p.tag);
        if (auto* sni = tls->get("server_name")) p.sni = sni->as_str();
        if (auto* ins = tls->get("insecure")) p.skip_cert_verify = ins->as_bool(false);
        auto ext_path = [&](JsonVal const& obj, std::string_view key, std::string& dst, std::string_view label)
            -> std::expected<void, std::string> {
            if (auto* v = obj.get(key); v && !v->as_str().empty()) {
                if (!allow_external_files) return std::unexpected("external " + std::string(label) + " is not allowed on " + p.tag);
                dst = v->as_str();
            }
            return {};
        };
        if (auto ok = ext_path(*tls, "certificate_path", p.ca_file, "tls.certificate_path"); !ok) return ok;
        if (auto* cert = tls->get("certificate")) p.ca_pem = sb_join_str_or_array(cert);
        if (auto ok = ext_path(*tls, "client_certificate_path", p.client_cert_file, "tls.client_certificate_path"); !ok) return ok;
        if (auto* cc = tls->get("client_certificate")) p.client_cert_pem = sb_join_str_or_array(cc);
        if (auto ok = ext_path(*tls, "client_key_path", p.client_key_file, "tls.client_key_path"); !ok) return ok;
        if (auto* ck = tls->get("client_key")) p.client_key_pem = sb_join_str_or_array(ck);
        if (auto* fr = tls->get("fragment")) p.tls_fragment = fr->as_bool(false);
        if (auto* rfr = tls->get("record_fragment")) p.tls_record_fragment = rfr->as_bool(false);
        if (auto ok = sb_append_pin_list(tls->get("certificate_sha256"), p.certificate_sha256, "certificate_sha256"); !ok) return ok;
        if (auto ok = sb_append_pin_list(tls->get("certificate_public_key_sha256"), p.certificate_sha256, "certificate_public_key_sha256"); !ok) return ok;
        if (auto* rpk = tls->get("remote_public_key"); rpk && !rpk->as_str().empty()) p.masque_remote_public_key = rpk->as_str();
        if (auto* alpn = tls->get("alpn")) {
            if (alpn->kind == JsonVal::Kind::arr_v) {
                for (auto const& a : alpn->arr) if (auto s = a.as_str(); !s.empty()) p.alpn.push_back(std::move(s));
            } else if (auto s = alpn->as_str(); !s.empty()) p.alpn.push_back(std::move(s));
        }
        if (auto* ech = tls->get("ech"); ech && ech->kind == JsonVal::Kind::obj_v && ech->get("enabled") && ech->get("enabled")->as_bool()) {
            if (auto ok = ext_path(*ech, "config_path", p.ech_config_file, "tls.ech.config_path"); !ok) return ok;
            if (p.ech_config_file.empty()) {
                if (auto* cfg = ech->get("config"); cfg && !sb_join_str_or_array(cfg).empty()) p.ech_config_pem = sb_join_str_or_array(cfg);
                else p.ech_dns = true;
            }
            if (auto* qn = ech->get("query_server_name"); qn && !qn->as_str().empty()) p.ech_query_server_name = qn->as_str();
        }
        if (auto* utls = tls->get("utls")) if (auto* fp = utls->get("fingerprint")) p.fingerprint = fp->as_str();
        if (auto* real = tls->get("reality"); real && real->get("enabled") && real->get("enabled")->as_bool()) {
            if (auto* pk = real->get("public_key")) p.reality_public_key = pk->as_str();
            if (auto* sid = real->get("short_id")) p.reality_short_id = sid->as_str();
            if (auto* mv = real->get("mldsa65_verify")) p.reality_mldsa65_verify = mv->as_str();
            else if (auto* pqv = real->get("pqv")) p.reality_mldsa65_verify = pqv->as_str();
        }
        if (p.tls_enabled && p.sni.empty()) p.sni = p.host;
        return {};
    }

    auto parse_singbox_endpoint(JsonVal const& ep, SingboxTargetRegistry const& targets,
                                bool allow_external_files, std::vector<std::string>* warnings)
        -> std::expected<ParsedProxy, std::string> {
        auto type = lower_ascii(sb_get_str(ep, "type"));
        auto tag_raw = clean_display_name(sb_get_str(ep, "tag"));
        ParsedProxy p{};
        p.ep_system = ep.get("system") && ep.get("system")->as_bool(false);
        if (p.ep_system && !allow_external_files)
            return std::unexpected("kernel TUN endpoint (system=true) is not allowed in untrusted subscription");
        p.ep_interface_name = allow_external_files ? (!sb_get_str(ep, "name").empty() ? sb_get_str(ep, "name") : sb_get_str(ep, "interface_name")) : std::string{};
        p.ep_on_demand = ep.get("on_demand") && ep.get("on_demand")->as_bool(false);
        if (auto lp = sb_valid_port(ep.get("listen_port"))) p.ep_listen_port = *lp;
        if (auto raw_um = !sb_get_str(ep, "udp_mapping").empty() ? sb_get_str(ep, "udp_mapping") : sb_get_str(ep, "l3_udp_mapping"); !raw_um.empty()) {
            auto um = lower_ascii(trim(raw_um));
            if (um != "endpoint-independent" && um != "address-dependent" && um != "address-port-dependent")
                return std::unexpected("invalid endpoint udp_mapping '" + raw_um + "'");
            p.l3_udp_mapping = std::move(um);
        }
        if (auto const* ito = ep.get("idle_timeout_s") ? ep.get("idle_timeout_s") : (ep.get("l3_idle_timeout_s") ? ep.get("l3_idle_timeout_s") : ep.get("idle_timeout"));
            ito && ito->kind != JsonVal::Kind::null_v) {
            auto secs = parse_l3_idle_timeout_s(*ito);
            if (!secs) return std::unexpected(secs.error());
            p.l3_idle_timeout_s = *secs;
        }
        if (auto* dt = ep.get("detour"); dt && dt->kind == JsonVal::Kind::str_v && !dt->sval.empty()) {
            auto res = resolve_sb_target(dt->sval, targets);
            p.detour_is_direct = res.is_direct; p.detour_raw = std::move(res.raw_name); p.detour = res.is_direct ? std::string{} : std::move(res.kdl_tag);
        }
        p.domain_resolver = sb_domain_resolver(ep);

        if (type == "wireguard") {
            p.protocol = ProxyProtocol::wireguard; p.tls_enabled = false;
            p.wg_private_key = sb_get_str(ep, "private_key");
            if (auto* addr = ep.get("address"); addr && addr->kind == JsonVal::Kind::arr_v) {
                for (auto const& a : addr->arr) {
                    auto s = a.as_str();
                    if (s.contains(':')) p.wg_local_ipv6 = s; else if (!s.empty()) p.wg_local_ipv4 = s;
                }
            } else if (addr && addr->kind == JsonVal::Kind::str_v && !addr->sval.empty()) {
                if (addr->sval.contains(':')) p.wg_local_ipv6 = addr->sval; else p.wg_local_ipv4 = addr->sval;
            }
            if (auto* peers = ep.get("peers"); peers && peers->kind == JsonVal::Kind::arr_v) {
                for (auto const& pe : peers->arr) {
                    if (pe.kind != JsonVal::Kind::obj_v)
                        return std::unexpected("WireGuard peer entry must be a JSON object");
                    ParsedWireGuardPeer peer{};
                    peer.host = !sb_get_str(pe, "address").empty() ? sb_get_str(pe, "address") : sb_get_str(pe, "server");
                    auto pt = sb_valid_port(pe.get("port") ? pe.get("port") : pe.get("server_port"));
                    if (!pt) return std::unexpected("invalid WireGuard peer port");
                    peer.port = *pt;
                    peer.public_key = sb_get_str(pe, "public_key");
                    peer.preshared_key = sb_get_str(pe, "pre_shared_key");
                    if (auto* aips = pe.get("allowed_ips"); aips && aips->kind == JsonVal::Kind::arr_v)
                        for (auto const& a : aips->arr) if (auto s = a.as_str(); !s.empty()) peer.allowed_ips.push_back(std::move(s));
                    if (auto* ka = pe.get("persistent_keepalive_interval"); ka && ka->as_int() && *ka->as_int() > 0)
                        peer.keepalive_s = static_cast<std::uint16_t>(std::min<std::int64_t>(*ka->as_int(), 65535));
                    if (auto* res = pe.get("reserved")) {
                        if (res->kind != JsonVal::Kind::arr_v || res->arr.size() != 3)
                            return std::unexpected("WireGuard peer 'reserved' must be an array of 3 integers in [0, 255]");
                        for (std::size_t i = 0; i < 3; ++i) {
                            auto const& item = res->arr[i];
                            if (item.kind != JsonVal::Kind::int_v || item.ival < 0 || item.ival > 255)
                                return std::unexpected("WireGuard peer 'reserved' entry must be an integer in [0, 255]");
                            peer.reserved[i] = static_cast<std::uint8_t>(item.ival);
                        }
                    }
                    p.wg_peers.push_back(std::move(peer));
                }
            }
            if (!p.wg_peers.empty()) {
                auto const& f = p.wg_peers.front();
                p.host = f.host; p.port = f.port; p.wg_peer_public_key = f.public_key;
                p.wg_preshared_key = f.preshared_key; p.wg_reserved = f.reserved; p.wg_keepalive_s = f.keepalive_s;
            }
            if (auto* mtu = ep.get("mtu"); mtu && mtu->as_int() && *mtu->as_int() >= 68 && *mtu->as_int() <= 1500)
                p.wg_mtu = static_cast<std::uint16_t>(*mtu->as_int());
            p.tag = sb_assigned_tag(ep, "wg-" + p.host, targets);
            p.display_name = tag_raw.empty() ? p.tag : tag_raw;
            if (p.host.empty() || !p.port || p.wg_private_key.empty() || p.wg_peer_public_key.empty())
                return std::unexpected("incomplete WireGuard endpoint '" + p.tag + "'");
            return p;
        }
        if (type == "tailscale") {
            p.protocol = ProxyProtocol::tailscale; p.tls_enabled = false;
            p.ts_control_url = sb_get_str(ep, "control_url"); p.ts_auth_key = sb_get_str(ep, "auth_key");
            auto sdir = !sb_get_str(ep, "state_directory").empty() ? sb_get_str(ep, "state_directory") : sb_get_str(ep, "state_dir");
            if (!sdir.empty()) {
                if (allow_external_files) p.ts_state_dir = std::move(sdir);
                else if (warnings) warnings->push_back("ignored external state_directory on tailscale endpoint in untrusted subscription");
            }
            p.ts_hostname = sb_get_str(ep, "hostname");
            p.ts_ephemeral = ep.get("ephemeral") && ep.get("ephemeral")->as_bool(false);
            p.ts_accept_routes = ep.get("accept_routes") && ep.get("accept_routes")->as_bool(false);
            p.ts_exit_node = sb_get_str(ep, "exit_node");
            p.ts_exit_node_allow_lan = ep.get("exit_node_allow_lan_access") && ep.get("exit_node_allow_lan_access")->as_bool(false);
            if (auto* ar = ep.get("advertise_routes"); ar && ar->kind == JsonVal::Kind::arr_v)
                for (auto const& r : ar->arr) if (auto s = r.as_str(); !s.empty()) p.ts_advertise_routes.push_back(std::move(s));
            if (auto* mtu = ep.get("mtu"); mtu && mtu->as_int() && *mtu->as_int() >= 1280 && *mtu->as_int() <= 1500)
                p.wg_mtu = static_cast<std::uint16_t>(*mtu->as_int());
            p.tag = sb_assigned_tag(ep, "ts-ep", targets); p.display_name = tag_raw.empty() ? p.tag : tag_raw;
            return p;
        }
        if (type == "openvpn-client" || type == "openvpn") {
            p.protocol = ProxyProtocol::openvpn_client; p.tls_enabled = true;
            p.host = sb_get_str(ep, "server");
            p.port = sb_valid_port(ep.get("server_port")).value_or(0);
            if (auto* srvs = ep.get("servers"); srvs && srvs->kind == JsonVal::Kind::arr_v) {
                for (auto const& s : srvs->arr) {
                    auto h = sb_get_str(s, "server");
                    if (h.empty()) h = sb_get_str(s, "host");
                    auto pt = sb_valid_port(s.get("server_port") ? s.get("server_port") : s.get("port"));
                    if (!h.empty() && pt) p.ovpn_remotes.push_back({std::move(h), *pt, lower_ascii(sb_get_str(s, "transport"))});
                }
                if (p.host.empty() && !p.ovpn_remotes.empty()) { p.host = p.ovpn_remotes.front().host; p.port = p.ovpn_remotes.front().port; }
            }
            if (p.host.empty() || !p.port) return std::unexpected("OpenVPN endpoint '" + tag_raw + "' missing server/server_port");
            p.tag = sb_assigned_tag(ep, "ovpn-" + p.host, targets);
            p.display_name = tag_raw.empty() ? p.tag : tag_raw;
            if (auto tr = lower_ascii(sb_get_str(ep, "transport")); tr == "tcp" || tr == "udp") p.ovpn_transport = tr;
            p.ovpn_cipher = lower_ascii(sb_get_str(ep, "cipher"));
            if (auto* dc = ep.get("data_ciphers"); dc && dc->kind == JsonVal::Kind::arr_v)
                for (auto const& c : dc->arr) if (auto s = lower_ascii(c.as_str()); !s.empty()) p.ovpn_data_ciphers.push_back(std::move(s));
            p.username = sb_get_str(ep, "username"); p.secret = sb_get_str(ep, "password");
            p.ovpn_tls_auth_mode = lower_ascii(sb_get_str(ep, "tls_auth_mode"));
            p.ovpn_static_key_file = sb_get_str(ep, "static_key_path");
            if (!p.ovpn_static_key_file.empty() && !allow_external_files)
                return std::unexpected("external openvpn static_key_path is not allowed on " + p.tag);
            p.ovpn_static_key_pem = sb_join_str_or_array(ep.get("static_key"));
            if (auto* kd = ep.get("key_direction"); kd && kd->as_int()) p.ovpn_key_direction = static_cast<int>(*kd->as_int());
            if (auto* mtu = ep.get("mtu"); mtu && mtu->as_int() && *mtu->as_int() >= 576 && *mtu->as_int() <= 1500)
                p.ovpn_mtu = static_cast<std::uint16_t>(*mtu->as_int());
            if (auto* mss = ep.get("mss_fix"); mss && mss->as_int() && *mss->as_int() >= 576 && *mss->as_int() <= 1500)
                p.ovpn_mss_fix = static_cast<std::uint16_t>(*mss->as_int());
            if (auto* rs = ep.get("reneg_sec"); rs && rs->as_int() && *rs->as_int() >= 0)
                p.ovpn_reneg_sec = static_cast<std::uint32_t>(std::min<std::int64_t>(*rs->as_int(), 86400));
            p.ovpn_route_no_pull = ep.get("route_no_pull") && ep.get("route_no_pull")->as_bool(false);
            if (auto ok = parse_singbox_tls_block(ep, p, allow_external_files); !ok) return std::unexpected(ok.error());
            return p;
        }
        if (type == "openconnect") {
            p.protocol = ProxyProtocol::openconnect; p.tls_enabled = true;
            p.host = sb_get_str(ep, "server");
            auto pt = sb_valid_port(ep.get("server_port"));
            if (p.host.empty() || !pt) return std::unexpected("OpenConnect endpoint '" + tag_raw + "' missing server/server_port");
            p.port = *pt;
            p.tag = sb_assigned_tag(ep, "oc-" + p.host, targets);
            p.display_name = tag_raw.empty() ? p.tag : tag_raw;
            p.username = sb_get_str(ep, "username"); p.secret = sb_get_str(ep, "password");
            p.oc_group = !sb_get_str(ep, "group").empty() ? sb_get_str(ep, "group") : sb_get_str(ep, "auth_group");
            p.oc_cookie = sb_get_str(ep, "cookie");
            p.oc_token_mode = lower_ascii(sb_get_str(ep, "token_mode"));
            p.oc_token_secret = sb_get_str(ep, "token_secret");
            p.oc_dtls = ep.get("dtls") ? ep.get("dtls")->as_bool(true) : !(ep.get("disable_dtls") && ep.get("disable_dtls")->as_bool(false));
            p.oc_user_agent = sb_get_str(ep, "user_agent");
            if (auto* mtu = ep.get("mtu"); mtu && mtu->as_int() && *mtu->as_int() >= 576 && *mtu->as_int() <= 1500)
                p.oc_mtu = static_cast<std::uint16_t>(*mtu->as_int());
            if (auto ok = parse_singbox_tls_block(ep, p, allow_external_files); !ok) return std::unexpected(ok.error());
            return p;
        }
        if (type == "masque-client" || type == "masque") {
            p.protocol = ProxyProtocol::masque_client; p.tls_enabled = true;
            p.host = sb_get_str(ep, "server");
            auto pt = sb_valid_port(ep.get("server_port"));
            if (p.host.empty() || !pt) return std::unexpected("MASQUE endpoint '" + tag_raw + "' missing server/server_port");
            p.port = *pt;
            p.tag = sb_assigned_tag(ep, "masque-" + p.host, targets);
            p.display_name = tag_raw.empty() ? p.tag : tag_raw;
            p.masque_authority = sb_get_str(ep, "authority");
            if (auto* v = ep.get("version"); v && v->as_int() && (*v->as_int() >= 1 && *v->as_int() <= 3))
                p.masque_version = static_cast<std::uint8_t>(*v->as_int());
            p.masque_disable_version_fallback = ep.get("disable_version_fallback") && ep.get("disable_version_fallback")->as_bool(false);
            p.masque_path = sb_get_str(ep, "path");
            p.masque_protocol = sb_get_str(ep, "protocol");
            p.username = sb_get_str(ep, "username");
            p.secret = !sb_get_str(ep, "bearer").empty() ? sb_get_str(ep, "bearer") :
                       (!sb_get_str(ep, "token").empty() ? sb_get_str(ep, "token") : sb_get_str(ep, "password"));
            for (std::string_view key : {"address", "local_address"})
                if (auto* la = ep.get(key); la && la->kind == JsonVal::Kind::arr_v)
                    for (auto const& a : la->arr) if (auto s = a.as_str(); !s.empty()) p.masque_local_addresses.push_back(std::move(s));
            if (auto* ar = ep.get("advertise_routes"); ar && ar->kind == JsonVal::Kind::arr_v)
                for (auto const& r : ar->arr) if (auto s = r.as_str(); !s.empty()) p.masque_advertise_routes.push_back(std::move(s));
            if (auto* mtu = ep.get("mtu"); mtu && mtu->as_int() && *mtu->as_int() >= 1280 && *mtu->as_int() <= 1500)
                p.masque_mtu = static_cast<std::uint16_t>(*mtu->as_int());
            if (auto ok = parse_singbox_tls_block(ep, p, allow_external_files); !ok) return std::unexpected(ok.error());
            return p;
        }
        return std::unexpected("unsupported sing-box endpoint type: " + type);
    }

    auto parse_singbox_dns_and_http(JsonVal const& root, ParsedDocument& doc,
                                    SingboxTargetRegistry const& targets, bool allow_external_files)
        -> std::expected<void, std::string> {
        if (auto* dns = root.get("dns"); dns && dns->kind == JsonVal::Kind::obj_v) {
            if (auto* srvs = dns->get("servers"); srvs && srvs->kind == JsonVal::Kind::arr_v) {
                std::set<std::string> used_dns_tags;
                std::vector<std::pair<JsonVal const*, std::string>> dns_entries;
                int idx = 0;
                for (auto const& s : srvs->arr) {
                    if (s.kind != JsonVal::Kind::obj_v) continue;
                    auto tp = lower_ascii(sb_get_str(s, "type"));
                    if (tp == "h3") tp = "https3";
                    if (tp != "local" && tp != "udp" && tp != "tcp" && tp != "tls" && tp != "https" &&
                        tp != "quic" && tp != "https3" && tp != "dhcp" && tp != "mdns" &&
                        tp != "tailscale" && tp != "openvpn" && tp != "openconnect")
                        continue;
                    auto raw = sb_get_str(s, "tag");
                    auto san = sanitize_tag(raw, "dns-" + std::to_string(idx++));
                    if (!raw.empty() && san == raw && used_dns_tags.insert(san).second)
                        doc.dns_server_raw_to_tag.try_emplace(raw, san);
                    dns_entries.emplace_back(&s, std::move(raw));
                }
                int idx2 = 0;
                std::vector<std::string> assigned_dns_tags;
                assigned_dns_tags.reserve(dns_entries.size());
                for (auto const& [_, raw] : dns_entries) {
                    if (!raw.empty()) {
                        if (auto it = doc.dns_server_raw_to_tag.find(raw); it != doc.dns_server_raw_to_tag.end()) {
                            assigned_dns_tags.push_back(it->second);
                        } else {
                            auto tag = assign_unique_tag(sanitize_tag(raw, "dns-" + std::to_string(idx2++)), used_dns_tags);
                            doc.dns_server_raw_to_tag.try_emplace(raw, tag);
                            assigned_dns_tags.push_back(std::move(tag));
                        }
                    } else {
                        assigned_dns_tags.push_back(assign_unique_tag("dns-" + std::to_string(idx2++), used_dns_tags));
                    }
                }
                for (std::size_t di = 0; di < dns_entries.size(); ++di) {
                    auto const& s = *dns_entries[di].first;
                    auto tp = lower_ascii(sb_get_str(s, "type"));
                    if (tp == "h3") tp = "https3";
                    ParsedDnsServer ds{};
                    ds.tag = std::move(assigned_dns_tags[di]);
                    ds.type = tp;
                    ds.host = sb_get_str(s, "server");
                    ds.port = sb_valid_port(s.get("server_port")).value_or(0);
                    ds.path = sb_get_str(s, "path");
                    if (auto* tls = s.get("tls"); tls && tls->kind == JsonVal::Kind::obj_v)
                        ds.server_name = sb_get_str(*tls, "server_name");
                    if (ds.server_name.empty()) ds.server_name = ds.host;
                    if (auto const* dt = s.get("detour"); dt && dt->kind == JsonVal::Kind::str_v && !dt->sval.empty()) {
                        auto res = resolve_sb_target(dt->sval, targets);
                        ds.detour_is_direct = res.is_direct;
                        ds.detour_raw = std::move(res.raw_name);
                        ds.detour = std::move(res.kdl_tag);
                    }
                    ds.domain_resolver = sb_domain_resolver_exact(s, doc.dns_server_raw_to_tag);
                    if (auto raw_ep = sb_get_str(s, "endpoint"); !raw_ep.empty()) {
                        auto eit = targets.raw_to_kdl_tag.find(raw_ep);
                        ds.endpoint_tag = (eit != targets.raw_to_kdl_tag.end()) ? eit->second : sanitize_tag(raw_ep, {});
                    }
                    ds.accept_default_resolvers = s.get("accept_default_resolvers") && s.get("accept_default_resolvers")->as_bool(false);
                    ds.accept_search_domain = s.get("accept_search_domain") && s.get("accept_search_domain")->as_bool(false);
                    doc.dns_servers.push_back(std::move(ds));
                }
            }
        }
        if (auto const* hcs = root.get("http_clients")) {
            if (hcs->kind != JsonVal::Kind::arr_v)
                return std::unexpected("http_clients must be a JSON array");
            std::set<std::string> seen_raw_hc, used_hc_tags;
            std::vector<std::string> raw_tags;
            raw_tags.reserve(hcs->arr.size());
            for (auto const& hc : hcs->arr) {
                if (hc.kind != JsonVal::Kind::obj_v)
                    return std::unexpected("http_clients[]: entry must be a JSON object");
                auto const* tv = hc.get("tag");
                if (!tv || tv->kind != JsonVal::Kind::str_v || trim(tv->sval).empty())
                    return std::unexpected("http_clients[]: missing or non-string client tag");
                auto san = sanitize_tag(tv->sval, {});
                if (san.empty())
                    return std::unexpected("http_clients[]: invalid client tag '" + tv->sval + "'");
                if (!seen_raw_hc.insert(tv->sval).second)
                    return std::unexpected("http_clients[]: duplicate client tag '" + tv->sval + "'");
                if (san == tv->sval) {
                    used_hc_tags.insert(san);
                    doc.http_client_raw_to_tag.emplace(tv->sval, san);
                }
                raw_tags.push_back(tv->sval);
            }
            for (std::size_t i = 0; i < hcs->arr.size(); ++i) {
                auto const& hc = hcs->arr[i];
                auto const& raw_tag = raw_tags[i];
                std::string kdl_tag;
                if (auto it = doc.http_client_raw_to_tag.find(raw_tag); it != doc.http_client_raw_to_tag.end()) {
                    kdl_tag = it->second;
                } else {
                    kdl_tag = assign_unique_tag(sanitize_tag(raw_tag, {}), used_hc_tags);
                    doc.http_client_raw_to_tag.emplace(raw_tag, kdl_tag);
                }
                ParsedHttpClient c{.tag = std::move(kdl_tag), .raw_tag = raw_tag};
                if (auto const* dt = hc.get("detour")) {
                    if (dt->kind != JsonVal::Kind::str_v || trim(dt->sval).empty())
                        return std::unexpected("http_clients[" + raw_tag + "]: 'detour' must be a non-empty string");
                    auto res = resolve_sb_target(dt->sval, targets);
                    c.detour_is_direct = res.is_direct;
                    c.detour_raw = std::move(res.raw_name);
                    c.detour = std::move(res.kdl_tag);
                } else {
                    c.detour_is_direct = true;
                    c.detour = "direct";
                }
                if (auto const* dr = hc.get("domain_resolver")) {
                    std::string dr_raw;
                    if (dr->kind == JsonVal::Kind::str_v) {
                        dr_raw = dr->sval;
                    } else if (dr->kind == JsonVal::Kind::obj_v) {
                        auto const* sv = dr->get("server");
                        if (!sv || sv->kind != JsonVal::Kind::str_v)
                            return std::unexpected("http_clients[" + raw_tag + "]: 'domain_resolver.server' must be a non-empty string");
                        dr_raw = sv->sval;
                    } else {
                        return std::unexpected("http_clients[" + raw_tag + "]: invalid 'domain_resolver' type");
                    }
                    if (trim(dr_raw).empty())
                        return std::unexpected("http_clients[" + raw_tag + "]: 'domain_resolver' must be non-empty");
                    auto dit = doc.dns_server_raw_to_tag.find(dr_raw);
                    if (dit == doc.dns_server_raw_to_tag.end())
                        return std::unexpected("http_clients[" + raw_tag + "]: domain_resolver '" + dr_raw + "' is not a declared DNS server");
                    c.domain_resolver = dit->second;
                }
                if (auto const* tls = hc.get("tls")) {
                    if (tls->kind != JsonVal::Kind::obj_v)
                        return std::unexpected("http_clients[" + raw_tag + "]: 'tls' must be a JSON object");
                    if (auto const* cp = tls->get("certificate_path")) {
                        if (cp->kind != JsonVal::Kind::str_v || trim(cp->sval).empty())
                            return std::unexpected("http_clients[" + raw_tag + "]: 'tls.certificate_path' must be a non-empty string");
                        if (allow_external_files) c.ca_file = cp->sval;
                        else doc.warnings.push_back("ignored external http_clients[" + raw_tag + "].tls.certificate_path in untrusted subscription");
                    }
                }
                doc.http_clients.push_back(std::move(c));
            }
        }
        return {};
    }
}
