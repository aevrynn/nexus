module provider;
import std;
import :detail;

namespace provider::detail {
    namespace {
        auto append_yaml_pins(YamlVal const* val, std::vector<std::string>& out, std::string_view field)
            -> std::expected<void, std::string> {
            if (!val || val->kind == YamlVal::Kind::null_v) return {};
            if (val->kind == YamlVal::Kind::str_v) {
                if (!val->sval.empty()) out.push_back(val->sval);
                return {};
            }
            if (val->kind == YamlVal::Kind::arr_v) {
                for (auto const& item : val->arr) {
                    if (item.kind != YamlVal::Kind::str_v || item.sval.empty())
                        return std::unexpected("invalid " + std::string(field) + " entry");
                    out.push_back(item.sval);
                }
                return {};
            }
            return std::unexpected("invalid " + std::string(field) + " type");
        }

        auto convert_clash_proxy(YamlVal const& item, bool allow_external_files) -> std::expected<ParsedProxy, std::string> {
            auto type_v = item.get("type");
            if (!type_v) return std::unexpected("proxy missing type");
            auto kind = lower_ascii(type_v->as_str());
            auto srv = item.get("server");
            auto port_v = item.get("port");
            auto port = port_v ? port_v->as_int() : std::nullopt;
            if (!srv || srv->as_str().empty() || !port || *port <= 0 || *port > 65535)
                return std::unexpected("proxy missing server or port");
            ParsedProxy p{};
            p.host = srv->as_str();
            p.port = static_cast<std::uint16_t>(*port);
            auto raw_name = item.get("name") ? clean_display_name(item.get("name")->as_str()) : std::string{};
            p.tag = sanitize_tag(raw_name, kind + "-" + p.host);
            p.display_name = raw_name.empty() ? p.tag : raw_name;
            if (auto* v = item.get("udp")) p.udp = v->as_bool(true);
            if (auto* v = item.get("udp-over-tcp")) p.uot = v->as_bool(false);
            if (auto* v = item.get("dialer-proxy")) {
                p.detour_raw = clean_display_name(v->as_str());
                p.detour = sanitize_tag(p.detour_raw, {});
            }
            if (auto* v = item.get("skip-cert-verify")) p.skip_cert_verify = v->as_bool(false);
            if (auto* v = item.get("client-fingerprint")) p.fingerprint = v->as_str();
            else if (auto* v2 = item.get("fingerprint")) p.fingerprint = v2->as_str();
            if (auto* v = item.get("servername")) p.sni = v->as_str();
            else if (auto* v2 = item.get("sni")) p.sni = v2->as_str();
            if (auto* smux = item.get("smux"); smux && smux->kind == YamlVal::Kind::map_v) {
                if (auto* en = smux->get("enabled"); en && en->as_bool()) {
                    p.mux_enabled = true;
                    if (auto* pr = smux->get("protocol")) p.mux_protocol = pr->as_str();
                }
            }
            if (kind == "vless") {
                p.protocol = ProxyProtocol::vless;
                p.secret = item.get("uuid") ? item.get("uuid")->as_str() : std::string{};
                p.flow = item.get("flow") ? item.get("flow")->as_str() : std::string{};
                if (auto* enc = item.get("encryption"); enc && !enc->as_str().empty() && lower_ascii(enc->as_str()) != "none")
                    p.vless_encryption = enc->as_str();
                p.tls_enabled = item.get("tls") ? item.get("tls")->as_bool(true) : true;
            } else if (kind == "trojan") {
                p.protocol = ProxyProtocol::trojan;
                p.secret = item.get("password") ? item.get("password")->as_str() : std::string{};
            } else if (kind == "ss" || kind == "shadowsocks") {
                p.protocol = ProxyProtocol::shadowsocks;
                p.tls_enabled = false;
                p.method = item.get("cipher") ? item.get("cipher")->as_str() : std::string{};
                p.secret = item.get("password") ? item.get("password")->as_str() : std::string{};
                return p;
            } else if (kind == "hysteria2" || kind == "hy2") {
                p.protocol = ProxyProtocol::hysteria2;
                p.secret = item.get("password") ? item.get("password")->as_str() : std::string{};
                if (auto* v = item.get("obfs")) p.obfs = v->as_str();
                if (auto* v = item.get("obfs-password")) p.obfs_password = v->as_str();
            } else if (kind == "tuic") {
                p.protocol = ProxyProtocol::tuic;
                p.username = item.get("uuid") ? item.get("uuid")->as_str() : std::string{};
                p.secret = item.get("password") ? item.get("password")->as_str() : std::string{};
                if (auto* v = item.get("congestion-controller")) p.congestion_control = v->as_str();
                if (auto* v = item.get("udp-relay-mode")) p.udp_relay_mode = v->as_str();
            } else if (kind == "anytls") {
                p.protocol = ProxyProtocol::anytls;
                p.secret = item.get("password") ? item.get("password")->as_str() : std::string{};
            } else if (kind == "snell") {
                p.protocol = ProxyProtocol::snell;
                p.tls_enabled = false;
                p.secret = item.get("psk") ? item.get("psk")->as_str() : std::string{};
                if (auto* v = item.get("version"); v && v->as_int()) p.snell_version = static_cast<int>(*v->as_int());
                if (auto* ob = item.get("obfs-opts")) {
                    if (auto* m = ob->get("mode")) p.obfs = m->as_str();
                    if (auto* h = ob->get("host")) p.host_header = h->as_str();
                }
                return p;
            } else if (kind == "naive") {
                p.protocol = ProxyProtocol::naive;
                p.username = item.get("username") ? item.get("username")->as_str() : std::string{};
                p.secret = item.get("password") ? item.get("password")->as_str() : std::string{};
                if (auto* v = item.get("network"); v && lower_ascii(v->as_str()) == "quic") p.naive_protocol = "h3";
            } else if (kind == "ssh") {
                p.protocol = ProxyProtocol::ssh;
                p.tls_enabled = false;
                p.username = item.get("username") ? item.get("username")->as_str() :
                    (item.get("user") ? item.get("user")->as_str() : std::string{});
                p.secret = item.get("password") ? item.get("password")->as_str() : std::string{};
                if (auto* pk = item.get("private-key")) {
                    auto key = pk->as_str();
                    if (!allow_external_files && !key.empty() && !key.contains("BEGIN ") &&
                        (is_host_absolute_path(key) || key.starts_with('~')))
                        return std::unexpected("external ssh private-key path is not allowed in untrusted subscription: " + p.tag);
                    p.path = std::move(key);
                }
                if (auto ok = append_yaml_pins(item.get("host-key-sha256"), p.certificate_sha256, "host-key-sha256"); !ok)
                    return std::unexpected(ok.error());
                if (auto* ci = item.get("cipher")) p.method = ci->as_str();
                return p;
            } else if (kind == "socks5") {
                p.protocol = ProxyProtocol::socks5;
                p.tls_enabled = item.get("tls") && (item.get("tls")->as_bool(false) || item.get("tls")->kind == YamlVal::Kind::map_v);
                if (p.tls_enabled) return std::unexpected("TLS over SOCKS5 is not supported: " + p.tag);
                for (auto key : {"certificate-sha256", "certificate_sha256",
                                 "certificate-public-key-sha256", "certificate_public_key_sha256"}) {
                    if (auto ok = append_yaml_pins(item.get(key), p.certificate_sha256, key); !ok)
                        return std::unexpected(ok.error());
                }
                if (!p.certificate_sha256.empty())
                    return std::unexpected("TLS certificate pin over SOCKS5 is not supported: " + p.tag);
                p.username = item.get("username") ? item.get("username")->as_str() : std::string{};
                p.secret = item.get("password") ? item.get("password")->as_str() : std::string{};
                return p;
            } else if (kind == "http") {
                p.protocol = ProxyProtocol::http_connect;
                if (auto* tv = item.get("tls"); tv && tv->kind == YamlVal::Kind::map_v)
                    return std::unexpected("unsupported nested tls map on HTTP proxy: " + p.tag);
                p.tls_enabled = item.get("tls") ? item.get("tls")->as_bool(false) : false;
                p.username = item.get("username") ? item.get("username")->as_str() : std::string{};
                p.secret = item.get("password") ? item.get("password")->as_str() : std::string{};
            } else if (kind == "wireguard") {
                p.protocol = ProxyProtocol::wireguard;
                p.tls_enabled = false;
                p.wg_private_key = item.get("private-key") ? item.get("private-key")->as_str() : std::string{};
                p.wg_peer_public_key = item.get("public-key") ? item.get("public-key")->as_str() : std::string{};
                if (auto* v = item.get("pre-shared-key")) p.wg_preshared_key = v->as_str();
                else if (auto* v2 = item.get("preshared-key")) p.wg_preshared_key = v2->as_str();
                if (auto* v = item.get("ip")) p.wg_local_ipv4 = v->as_str();
                if (auto* v = item.get("ipv6")) p.wg_local_ipv6 = v->as_str();
                if (auto* v = item.get("mtu"); v && v->as_int() && *v->as_int() >= 68 && *v->as_int() <= 65535)
                    p.wg_mtu = static_cast<std::uint16_t>(*v->as_int());
                if (auto* r = item.get("reserved"); r && r->kind == YamlVal::Kind::arr_v && r->arr.size() == 3) {
                    for (std::size_t i = 0; i < 3; ++i)
                        p.wg_reserved[i] = static_cast<std::uint8_t>(r->arr[i].as_int().value_or(0));
                }
                return p;
            } else {
                return std::unexpected("unsupported Clash proxy type: " + kind);
            }
            if (p.sni.empty() && p.tls_enabled) p.sni = p.host;
            for (auto key : {"certificate-sha256", "certificate_sha256",
                             "certificate-public-key-sha256", "certificate_public_key_sha256"}) {
                if (auto ok = append_yaml_pins(item.get(key), p.certificate_sha256, key); !ok)
                    return std::unexpected(ok.error());
            }
            if (auto* ro = item.get("reality-opts")) {
                if (auto* pk = ro->get("public-key")) p.reality_public_key = pk->as_str();
                if (auto* sid = ro->get("short-id")) p.reality_short_id = sid->as_str();
                if (auto* mv = ro->get("mldsa65-verify")) p.reality_mldsa65_verify = mv->as_str();
                else if (auto* pqv = ro->get("pqv")) p.reality_mldsa65_verify = pqv->as_str();
            }
            if (auto* net = item.get("network")) {
                auto nt = lower_ascii(net->as_str());
                if (nt == "ws") p.transport = "websocket";
                else if (nt == "grpc" || nt == "httpupgrade" || nt == "xhttp") p.transport = nt;
            }
            if (auto* ws = item.get("ws-opts")) {
                if (auto* pa = ws->get("path")) p.path = pa->as_str();
                if (auto* hd = ws->get("headers")) if (auto* h = hd->get("Host")) p.host_header = h->as_str();
            }
            if (auto* gr = item.get("grpc-opts")) {
                if (auto* sn = gr->get("grpc-service-name")) p.service_name = sn->as_str();
            }
            if (auto* xh = item.get("xhttp-opts")) {
                if (auto* pa = xh->get("path")) p.path = pa->as_str();
                if (auto* h = xh->get("host")) p.host_header = h->as_str();
                if (auto* m = xh->get("mode")) p.xhttp_mode = m->as_str();
            }
            return p;
        }
    }

    auto parse_clash_yaml(std::string_view body, bool allow_external_files) -> std::expected<ParsedDocument, std::string> {
        auto root = parse_yaml_dom(body);
        if (!root) return std::unexpected(root.error());
        if (root->kind != YamlVal::Kind::map_v) return std::unexpected("Clash YAML root must be a mapping");
        ParsedDocument doc{};
        doc.detected_format = ProviderFormat::clash_yaml;
        if (auto* mp = root->get("mixed-port"); mp && mp->as_int() && *mp->as_int() > 0 && *mp->as_int() <= 65535) {
            doc.inbound_port = static_cast<std::uint16_t>(*mp->as_int());
            doc.inbound_type = "mixed";
        } else if (auto* sp = root->get("socks-port"); sp && sp->as_int() && *sp->as_int() > 0 && *sp->as_int() <= 65535) {
            doc.inbound_port = static_cast<std::uint16_t>(*sp->as_int());
            doc.inbound_type = "socks5";
        } else if (auto* hp = root->get("port"); hp && hp->as_int() && *hp->as_int() > 0 && *hp->as_int() <= 65535) {
            doc.inbound_port = static_cast<std::uint16_t>(*hp->as_int());
            doc.inbound_type = "http";
        }
        if (auto* px = root->get("proxies"); px && px->kind == YamlVal::Kind::arr_v) {
            for (auto const& item : px->arr) {
                auto p = convert_clash_proxy(item, allow_external_files);
                if (!p) doc.warnings.push_back(p.error());
                else doc.proxies.push_back(std::move(*p));
            }
        }
        if (auto* pgs = root->get("proxy-groups"); pgs && pgs->kind == YamlVal::Kind::arr_v) {
            for (auto const& item : pgs->arr) {
                auto* nv = item.get("name");
                if (!nv) continue;
                auto raw_gname = clean_display_name(nv->as_str());
                if (raw_gname.empty()) continue;
                ParsedGroup g{};
                g.display_name = raw_gname;
                auto gl = lower_ascii(raw_gname);
                g.name = (gl == "direct" || gl == "block") ? (gl + "-group") : raw_gname;
                auto t = lower_ascii(item.get("type") ? item.get("type")->as_str() : std::string("select"));
                g.type = (t == "select") ? "selector" : (t == "url-test" || t == "fallback" || t == "load-balance") ? t : "selector";
                if (auto* pr = item.get("proxies"); pr && pr->kind == YamlVal::Kind::arr_v) {
                    for (auto const& m : pr->arr) {
                        auto s = clean_display_name(m.as_str());
                        auto l = lower_ascii(s);
                        if (l == "direct") g.members.push_back("direct");
                        else if (l == "reject" || l == "reject-drop" || l == "block") g.members.push_back("block");
                        else if (!s.empty()) g.members.push_back(std::move(s));
                    }
                }
                if (auto* us = item.get("use"); us && us->kind == YamlVal::Kind::arr_v) {
                    for (auto const& u : us->arr)
                        if (auto s = sanitize_tag(u.as_str(), {}); !s.empty()) g.use_providers.push_back(std::move(s));
                }
                if (auto* u = item.get("url"); u && !u->as_str().empty()) g.probe_url = u->as_str();
                if (auto* iv = item.get("interval"); iv && iv->as_int()) {
                    auto sec = *iv->as_int();
                    auto ms = sec <= 0 ? std::int64_t{500} : (sec >= 3600 ? std::int64_t{3600000} : sec * 1000);
                    g.interval_ms = static_cast<std::uint32_t>(std::clamp<std::int64_t>(ms, 500, 3600000));
                }
                if (auto* to = item.get("timeout"); to && to->as_int())
                    g.timeout_ms = static_cast<std::uint32_t>(std::clamp<std::int64_t>(*to->as_int(), 100, 10000));
                if (auto* tl = item.get("tolerance"); tl && tl->as_int())
                    g.tolerance_ms = static_cast<std::uint32_t>(std::clamp<std::int64_t>(*tl->as_int(), 0, 10000));
                doc.groups.push_back(std::move(g));
            }
        }
        if (auto* rps = root->get("rule-providers"); rps && rps->kind == YamlVal::Kind::map_v) {
            for (auto const& [k, v] : rps->map) {
                if (v.kind != YamlVal::Kind::map_v) continue;
                auto tag = sanitize_tag(k, {});
                if (tag.empty()) continue;
                ParsedRuleSet rs{};
                rs.tag = tag;
                auto t = lower_ascii(v.get("type") ? v.get("type")->as_str() : std::string("http"));
                rs.source_type = (t == "file" || t == "local") ? "local" : "remote";
                auto beh = lower_ascii(v.get("behavior") ? v.get("behavior")->as_str() : std::string("classical"));
                auto fmt = lower_ascii(v.get("format") ? v.get("format")->as_str() : std::string{});
                if (fmt == "srs" || fmt == "nxmm" || fmt == "json" || fmt == "kdl" || fmt == "beve" ||
                    fmt == "domain-list" || fmt == "ipcidr-list" || fmt == "classical" || fmt == "adguard") {
                    rs.format = fmt;
                } else if (fmt == "mrs") {
                    doc.warnings.push_back("Clash rule-provider '" + tag + "' uses unsupported mrs format");
                    rs.format = "mrs";
                } else if (beh == "domain") {
                    rs.format = "domain-list";
                } else if (beh == "ipcidr") {
                    rs.format = "ipcidr-list";
                } else {
                    rs.format = "classical";
                }
                if (auto* u = v.get("url")) rs.url = std::string(trim(u->as_str()));
                if (auto* p = v.get("path")) rs.path = std::string(trim(p->as_str()));
                if (auto* iv = v.get("interval"); iv && iv->as_int()) {
                    auto sec = *iv->as_int();
                    auto ms = sec <= 0 ? std::int64_t{60000} : (sec >= 86400 ? std::int64_t{86400000} : sec * 1000);
                    rs.update_interval_ms = static_cast<std::uint32_t>(std::clamp<std::int64_t>(ms, 1000, 86400000));
                }
                doc.rule_sets.push_back(std::move(rs));
            }
        }
        auto map_clash_target = [](std::string_view raw) -> std::pair<std::string, std::string> {
            auto clean = clean_display_name(raw);
            auto l = lower_ascii(clean);
            if (l == "direct") return {"direct", "direct"};
            if (l == "reject" || l == "reject-drop" || l == "block") return {"block", "block"};
            return {clean.empty() ? std::string("direct") : clean, clean.empty() ? std::string("direct") : clean};
        };
        if (auto* rls = root->get("rules"); rls && rls->kind == YamlVal::Kind::arr_v) {
            for (auto const& r : rls->arr) {
                auto line = r.as_str();
                auto c1 = line.find(',');
                if (c1 == std::string::npos) continue;
                auto kind = lower_ascii(trim(std::string_view(line).substr(0, c1)));
                auto rest = std::string_view(line).substr(c1 + 1);
                if (kind == "match" || kind == "final") {
                    auto raw_t = trim(rest);
                    if (auto ce = raw_t.find(','); ce != std::string_view::npos) raw_t = trim(raw_t.substr(0, ce));
                    auto [tgt, tgt_raw] = map_clash_target(raw_t);
                    doc.default_outbound = std::move(tgt);
                    doc.default_outbound_raw = std::move(tgt_raw);
                    continue;
                }
                std::string val;
                std::string_view rem;
                if (kind == "domain-regex") {
                    auto work = trim(rest);
                    auto last_c = work.rfind(',');
                    if (last_c == std::string_view::npos) continue;
                    auto tail = trim(work.substr(last_c + 1));
                    if (lower_ascii(tail) == "no-resolve") {
                        work = trim(work.substr(0, last_c));
                        last_c = work.rfind(',');
                        if (last_c == std::string_view::npos) continue;
                        tail = trim(work.substr(last_c + 1));
                    }
                    val = std::string(trim(work.substr(0, last_c)));
                    rem = tail;
                } else {
                    auto c2 = rest.find(',');
                    if (c2 == std::string_view::npos) continue;
                    val = std::string(trim(rest.substr(0, c2)));
                    rem = trim(rest.substr(c2 + 1));
                    if (auto c3 = rem.find(','); c3 != std::string_view::npos) rem = trim(rem.substr(0, c3));
                }
                if (val.empty()) continue;
                auto [target, target_raw] = map_clash_target(rem);
                std::string k;
                if (kind == "domain") k = "domain";
                else if (kind == "domain-suffix") k = "domain-suffix";
                else if (kind == "domain-keyword") k = "domain-keyword";
                else if (kind == "domain-regex") k = "domain-regex";
                else if (kind == "domain-wildcard") k = "domain-wildcard";
                else if (kind == "ip-cidr" || kind == "ip-cidr6") k = "ip-cidr";
                else if (kind == "src-ip-cidr") k = "source-ip-cidr";
                else if (kind == "geoip") { k = "geoip"; val = lower_ascii(val); }
                else if (kind == "geosite") { k = "geosite"; val = lower_ascii(val); }
                else if (kind == "dst-port") k = "port";
                else if (kind == "src-port") k = "source-port";
                else if (kind == "process-name") k = "process-name";
                else if (kind == "process-path") k = "process-path";
                else if (kind == "process-path-regex") k = "process-path-regex";
                else if (kind == "network") k = "network";
                else if (kind == "rule-set") k = "rule-set";
                if (!k.empty()) {
                    ParsedRule rule{k, val, target, false, std::move(target_raw), {{k, {val}}}};
                    doc.rules.push_back(std::move(rule));
                }
            }
        }
        if (doc.proxies.empty() && doc.groups.empty() && !doc.warnings.empty())
            return std::unexpected("no supported proxies in Clash YAML (" + doc.warnings.front() + ")");
        return doc;
    }
}
