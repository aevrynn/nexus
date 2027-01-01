// sing-box TLS and endpoint import.
module provider;
import std;
import :detail;

namespace provider::detail {
    namespace {
        auto sb_assigned_tag(JsonVal const& ob, std::string_view fallback,
                             SingboxTargetRegistry const& targets) -> std::string {
            if (auto const* tv = ob.get("tag"); tv && tv->kind == JsonVal::Kind::str_v && !tv->sval.empty()) {
                if (auto it = targets.raw_to_kdl_tag.find(tv->sval); it != targets.raw_to_kdl_tag.end())
                    return it->second;
            }
            return sanitize_tag(clean_display_name(get_str(ob, "tag")), fallback);
        }

        auto parse_l3_idle_timeout_s(JsonVal const& v) -> std::expected<std::uint32_t, std::string> {
            if (v.kind == JsonVal::Kind::int_v) {
                if (v.ival < 10 || v.ival > 86400)
                    return provider_error("endpoint idle_timeout_s must be in 10..86400");
                return static_cast<std::uint32_t>(v.ival);
            }
            if (v.kind == JsonVal::Kind::str_v) {
                auto s = trim(v.sval);
                std::int64_t num = 0;
                auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), num);
                if (ec != std::errc{} || num <= 0)
                    return provider_error("invalid endpoint idle_timeout_s value '", v.sval, "'");
                auto unit = lower_ascii(trim(s.substr(static_cast<std::size_t>(ptr - s.data()))));
                std::int64_t mult = 1;
                if (unit.empty() || unit == "s" || unit == "sec") mult = 1;
                else if (unit == "m" || unit == "min") mult = 60;
                else if (unit == "h" || unit == "hr") mult = 3600;
                else return provider_error("unsupported endpoint idle_timeout unit '", v.sval, "'");
                if (num > 86400 / mult || num * mult < 10 || num * mult > 86400)
                    return provider_error("endpoint idle_timeout_s must be in 10..86400");
                return static_cast<std::uint32_t>(num * mult);
            }
            return provider_error("invalid endpoint idle_timeout_s type");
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
                    return provider_error("invalid ", field, " entry");
                out.push_back(item.sval);
            }
            return {};
        }
        return provider_error("invalid ", field, " type");
    }

    auto parse_singbox_tls_block(JsonVal const& ob, ParsedProxy& p, bool allow_external_files) -> std::expected<void, std::string> {
        auto* tls = ob.get("tls");
        if (!tls || tls->kind == JsonVal::Kind::null_v) {
            if (p.tls_enabled && p.sni.empty()) p.sni = p.host;
            return {};
        }
        if (tls->kind != JsonVal::Kind::obj_v) return provider_error("invalid tls block on ", p.tag);
        if (auto* en = tls->get("enabled")) p.tls_enabled = en->as_bool(true);
        if (p.protocol == ProxyProtocol::socks5 && p.tls_enabled)
            return provider_error("TLS over SOCKS5 is not supported: ", p.tag);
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
        if (auto* method = tls->get("fragment")) {
            p.tls_fragment = method->sval == "segment";
            p.tls_record_fragment = method->sval == "record";
        }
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
                                bool allow_external_files, std::vector<std::string>* warnings, SingboxPeer const* selected)
        -> std::expected<ParsedProxy, std::string> {
        auto type = lower_ascii(get_str(ep, "type"));
        auto tag_raw = clean_display_name(get_str(ep, "tag"));
        ParsedProxy p{};
        p.ep_system = get_bool(ep, type == "tailscale" ? "system_interface" : "system");
        if (p.ep_system && !allow_external_files)
            return provider_error("kernel TUN endpoint (system=true) is not allowed in untrusted subscription");
        if (allow_external_files)
            p.ep_interface_name = type == "tailscale" ? get_str(ep, "system_interface_name") : first_str(ep, {"name", "interface_name"});
        p.ep_on_demand = get_bool(ep, "on_demand");
        if (auto lp = valid_port(ep.get("listen_port"))) p.ep_listen_port = *lp;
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
        auto dr = targets.domain_resolver(ep.get("domain_resolver"), "endpoints[].domain_resolver");
        if (!dr) return std::unexpected(dr.error());
        p.domain_resolver = std::move(*dr);

        if (type == "wireguard") {
            p.protocol = ProxyProtocol::wireguard; p.tls_enabled = false;
            p.wg_private_key = get_str(ep, "private_key");
            if (auto* addr = ep.get("address"); addr && addr->kind == JsonVal::Kind::arr_v) {
                for (auto const& a : addr->arr) {
                    auto s = a.as_str();
                    if (s.contains(':')) p.wg_local_ipv6 = s; else if (!s.empty()) p.wg_local_ipv4 = s;
                }
            } else if (addr && addr->kind == JsonVal::Kind::str_v && !addr->sval.empty()) {
                if (addr->sval.contains(':')) p.wg_local_ipv6 = addr->sval; else p.wg_local_ipv4 = addr->sval;
            }
            // Selection is resolved once before parsing references. Each
            // converted endpoint has one dial target, including the default.
            auto const* peers = ep.get("peers");
            if (!peers || peers->arr.empty()) return provider_error("WireGuard endpoint requires peers");
            auto const& peer = selected ? *selected->peer : peers->arr.front();
            p.host = get_str(peer, "address");
            p.port = valid_port(peer.get("port")).value_or(0);
            p.wg_peer_public_key = get_str(peer, "public_key");
            p.wg_preshared_key = get_str(peer, "pre_shared_key");
            if (auto* ka = peer.get("persistent_keepalive_interval")) {
                auto seconds = ka->as_int();
                if (!seconds || *seconds < 0 || *seconds > 65535)
                    return provider_error("invalid WireGuard persistent_keepalive_interval");
                p.wg_keepalive_s = static_cast<std::uint16_t>(*seconds);
            }
            if (auto* res = peer.get("reserved")) {
                if (res->arr.size() != p.wg_reserved.size())
                    return provider_error("WireGuard peer 'reserved' must contain three bytes");
                for (std::size_t i = 0; i < p.wg_reserved.size(); ++i) {
                    auto const& item = res->arr[i];
                    if (item.kind != JsonVal::Kind::int_v || item.ival < 0 || item.ival > 255)
                        return provider_error("WireGuard peer 'reserved' entry must be an integer in [0, 255]");
                    p.wg_reserved[i] = static_cast<std::uint8_t>(item.ival);
                }
            }
            if (auto* mtu = ep.get("mtu"); mtu && mtu->as_int() && *mtu->as_int() >= 68 && *mtu->as_int() <= 1500)
                p.wg_mtu = static_cast<std::uint16_t>(*mtu->as_int());
            if (selected) tag_raw = selected->name;
            p.tag = selected ? targets.raw_to_kdl_tag.at(tag_raw) : sb_assigned_tag(ep, "wg-" + p.host, targets);
            p.display_name = tag_raw.empty() ? p.tag : tag_raw;
            if (p.host.empty() || !p.port || p.wg_private_key.empty() || p.wg_peer_public_key.empty())
                return provider_error("incomplete WireGuard endpoint '", p.tag, "'");
            return p;
        }
        if (type == "netbird") {
            using Kind=JsonVal::Kind;
            constexpr std::string_view strings[]{"type","tag","name","management_url","setup_key","state_directory",
                                                 "hostname","exit_node","detour"};
            constexpr std::string_view integers[]{"mtu","listen_port"};
            for (auto const& [field,value]:ep.obj) {
                if (value.kind==Kind::null_v) continue;
                if (std::ranges::contains(strings,field) && value.kind==Kind::str_v) continue;
                if (std::ranges::contains(integers,field) && value.kind==Kind::int_v) continue;
                if ((field=="system" || field=="on_demand") && value.kind==Kind::bool_v) continue;
                if (field=="domain_resolver" || field=="relay_dialer") continue;
                return provider_error("unsupported or invalid NetBird endpoint field '",field,"'");
            }
            if (p.ep_system && p.ep_on_demand) return provider_error("system NetBird endpoint cannot use on_demand");
            if (auto mtu=ep.get("mtu");mtu && mtu->kind!=Kind::null_v) {
                if (mtu->ival<1280 || mtu->ival>1500) return provider_error("invalid NetBird mtu");
                p.wg_mtu=static_cast<std::uint16_t>(mtu->ival);
            }
            if (auto port=ep.get("listen_port");port && port->kind!=Kind::null_v &&
                (port->ival<0 || port->ival>65535)) return provider_error("invalid NetBird listen_port");
            p.protocol=ProxyProtocol::netbird;
            p.nb_control_url=get_str(ep,"management_url");
            p.nb_setup_key=get_str(ep,"setup_key");
            p.nb_state_dir=get_str(ep,"state_directory");
            if (!p.nb_state_dir.empty() && (!allow_external_files || !is_host_absolute_path(p.nb_state_dir)))
                return provider_error("NetBird state_directory requires a trusted absolute path");
            p.nb_hostname=get_str(ep,"hostname");
            p.nb_exit_node=get_str(ep,"exit_node");
            if (!p.nb_control_url.empty() && !p.nb_control_url.starts_with("https://"))
                return provider_error("NetBird management_url must use HTTPS");
            if (auto dialer=ep.get("relay_dialer");dialer && dialer->kind!=Kind::null_v) {
                if (dialer->kind!=Kind::obj_v) return provider_error("invalid NetBird relay_dialer");
                for (auto const& [field,value]:dialer->obj) {
                    if (field!="detour" || value.kind!=Kind::str_v || value.sval.empty())
                        return provider_error("unsupported or invalid NetBird relay_dialer field '",field,"'");
                    auto resolved=resolve_sb_target(value.sval,targets);
                    p.nb_relay_detour=resolved.is_direct ? "direct" : std::move(resolved.kdl_tag);
                    if (p.nb_relay_detour.empty()) return provider_error("undefined NetBird relay_dialer detour");
                }
            }
            p.tag=sb_assigned_tag(ep,"netbird",targets);
            p.display_name=tag_raw.empty() ? p.tag : tag_raw;
            return p;
        }
        if (type == "tailscale") {
            p.protocol = ProxyProtocol::tailscale; p.tls_enabled = false;
            p.ts_control_url = get_str(ep, "control_url"); p.ts_auth_key = get_str(ep, "auth_key");
            auto sdir = first_str(ep, {"state_directory", "state_dir"});
            if (!sdir.empty()) {
                if (allow_external_files) p.ts_state_dir = std::move(sdir);
                else if (warnings) warnings->push_back("ignored external state_directory on tailscale endpoint in untrusted subscription");
            }
            p.ts_hostname = get_str(ep, "hostname");
            p.ts_ephemeral = get_bool(ep, "ephemeral");
            p.ts_accept_routes = get_bool(ep, "accept_routes");
            p.ts_exit_node = get_str(ep, "exit_node");
            p.ts_exit_node_allow_lan = get_bool(ep, "exit_node_allow_lan_access");
            if (auto* ar = ep.get("advertise_routes"); ar && ar->kind == JsonVal::Kind::arr_v)
                for (auto const& r : ar->arr) if (auto s = r.as_str(); !s.empty()) p.ts_advertise_routes.push_back(std::move(s));
            if (auto* mtu = ep.get("mtu"); mtu && mtu->as_int() && *mtu->as_int() >= 1280 && *mtu->as_int() <= 1500)
                p.wg_mtu = static_cast<std::uint16_t>(*mtu->as_int());
            p.tag = sb_assigned_tag(ep, "ts-ep", targets); p.display_name = tag_raw.empty() ? p.tag : tag_raw;
            return p;
        }
        if (type == "openvpn-client" || type == "openvpn") {
            p.protocol = ProxyProtocol::openvpn_client; p.tls_enabled = true;
            p.host = get_str(ep, "server");
            p.port = valid_port(ep.get("server_port")).value_or(0);
            if (auto* srvs = ep.get("servers"); srvs && srvs->kind == JsonVal::Kind::arr_v) {
                for (auto const& s : srvs->arr) {
                    auto h = first_str(s, {"server", "host"});
                    auto pt = valid_port(s.get("server_port") ? s.get("server_port") : s.get("port"));
                    if (!h.empty() && pt) p.ovpn_remotes.push_back({std::move(h), *pt, lower_ascii(get_str(s, "transport"))});
                }
                if (p.host.empty() && !p.ovpn_remotes.empty()) { p.host = p.ovpn_remotes.front().host; p.port = p.ovpn_remotes.front().port; }
            }
            if (p.host.empty() || !p.port) return provider_error("OpenVPN endpoint '", tag_raw, "' missing server/server_port");
            p.tag = sb_assigned_tag(ep, "ovpn-" + p.host, targets);
            p.display_name = tag_raw.empty() ? p.tag : tag_raw;
            if (auto tr = lower_ascii(get_str(ep, "transport")); tr == "tcp" || tr == "udp") p.ovpn_transport = tr;
            p.ovpn_cipher = lower_ascii(get_str(ep, "cipher"));
            if (auto* dc = ep.get("data_ciphers"); dc && dc->kind == JsonVal::Kind::arr_v)
                for (auto const& c : dc->arr) if (auto s = lower_ascii(c.as_str()); !s.empty()) p.ovpn_data_ciphers.push_back(std::move(s));
            p.username = get_str(ep, "username"); p.secret = get_str(ep, "password");
            p.ovpn_tls_auth_mode = lower_ascii(get_str(ep, "tls_auth_mode"));
            p.ovpn_static_key_file = get_str(ep, "static_key_path");
            if (!p.ovpn_static_key_file.empty() && !allow_external_files)
                return provider_error("external openvpn static_key_path is not allowed on ", p.tag);
            p.ovpn_static_key_pem = sb_join_str_or_array(ep.get("static_key"));
            if (auto* kd = ep.get("key_direction"); kd && kd->as_int()) p.ovpn_key_direction = static_cast<int>(*kd->as_int());
            if (auto* mtu = ep.get("mtu"); mtu && mtu->as_int() && *mtu->as_int() >= 576 && *mtu->as_int() <= 1500)
                p.ovpn_mtu = static_cast<std::uint16_t>(*mtu->as_int());
            if (auto* mss = ep.get("mss_fix"); mss && mss->as_int() && *mss->as_int() >= 576 && *mss->as_int() <= 1500)
                p.ovpn_mss_fix = static_cast<std::uint16_t>(*mss->as_int());
            if (auto* rs = ep.get("reneg_sec"); rs && rs->as_int() && *rs->as_int() >= 0)
                p.ovpn_reneg_sec = static_cast<std::uint32_t>(std::min<std::int64_t>(*rs->as_int(), 86400));
            p.ovpn_route_no_pull = get_bool(ep, "route_no_pull");
            if (auto ok = parse_singbox_tls_block(ep, p, allow_external_files); !ok) return std::unexpected(ok.error());
            return p;
        }
        if (type == "openconnect") {
            p.protocol = ProxyProtocol::openconnect; p.tls_enabled = true;
            p.host = get_str(ep, "server");
            auto pt = valid_port(ep.get("server_port"));
            if (p.host.empty() || !pt) return provider_error("OpenConnect endpoint '", tag_raw, "' missing server/server_port");
            p.port = *pt;
            p.tag = sb_assigned_tag(ep, "oc-" + p.host, targets);
            p.display_name = tag_raw.empty() ? p.tag : tag_raw;
            p.username = get_str(ep, "username"); p.secret = get_str(ep, "password");
            p.oc_group = first_str(ep, {"group", "auth_group"});
            p.oc_cookie = get_str(ep, "cookie");
            p.oc_token_mode = lower_ascii(get_str(ep, "token_mode"));
            p.oc_token_secret = get_str(ep, "token_secret");
            auto const* dtls = ep.get("dtls");
            p.oc_dtls = dtls ? dtls->as_bool(true) : !get_bool(ep, "disable_dtls");
            p.oc_user_agent = get_str(ep, "user_agent");
            if (auto* mtu = ep.get("mtu"); mtu && mtu->as_int() && *mtu->as_int() >= 576 && *mtu->as_int() <= 1500)
                p.oc_mtu = static_cast<std::uint16_t>(*mtu->as_int());
            if (auto ok = parse_singbox_tls_block(ep, p, allow_external_files); !ok) return std::unexpected(ok.error());
            return p;
        }
        if (type == "masque-client" || type == "masque") {
            p.protocol = ProxyProtocol::masque_client; p.tls_enabled = true;
            p.host = get_str(ep, "server");
            auto pt = valid_port(ep.get("server_port"));
            if (p.host.empty() || !pt) return provider_error("MASQUE endpoint '", tag_raw, "' missing server/server_port");
            p.port = *pt;
            p.tag = sb_assigned_tag(ep, "masque-" + p.host, targets);
            p.display_name = tag_raw.empty() ? p.tag : tag_raw;
            p.masque_authority = get_str(ep, "authority");
            if (auto* v = ep.get("version"); v && v->as_int() && (*v->as_int() >= 1 && *v->as_int() <= 3))
                p.masque_version = static_cast<std::uint8_t>(*v->as_int());
            p.masque_disable_version_fallback = get_bool(ep, "disable_version_fallback");
            p.masque_path = get_str(ep, "path");
            p.masque_protocol = get_str(ep, "protocol");
            p.username = get_str(ep, "username");
            p.secret = first_str(ep, {"bearer", "token", "password"});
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
        return provider_error("unsupported sing-box endpoint type: ", type);
    }
}
