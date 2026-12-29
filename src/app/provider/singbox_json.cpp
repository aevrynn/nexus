// Import sing-box outbounds, groups and SIP008 server lists.
module provider;
import std;
import :detail;

namespace provider::detail {
    namespace {
        auto append_utf8(std::string& out, unsigned cp) -> void {
            if (cp < 0x80) out.push_back(static_cast<char>(cp));
            else if (cp < 0x800) { out.push_back(static_cast<char>(0xc0 | (cp >> 6))); out.push_back(static_cast<char>(0x80 | (cp & 0x3f))); }
            else if (cp < 0x10000) { out.push_back(static_cast<char>(0xe0 | (cp >> 12))); out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f))); out.push_back(static_cast<char>(0x80 | (cp & 0x3f))); }
            else { out.push_back(static_cast<char>(0xf0 | (cp >> 18))); out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f))); out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f))); out.push_back(static_cast<char>(0x80 | (cp & 0x3f))); }
        }

        struct JsonDomParser {
            std::string_view src;
            std::size_t pos = 0;
            auto skip_ws() noexcept -> void { while (pos < src.size() && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\n' || src[pos] == '\r')) ++pos; }
            auto take(char ch) noexcept -> bool { skip_ws(); if (pos >= src.size() || src[pos] != ch) return false; ++pos; return true; }
            auto read_string() -> std::expected<std::string, std::string> {
                if (!take('"')) return provider_error("expected JSON string");
                std::string out;
                auto is_cont = [](unsigned char b) noexcept { return (b & 0xc0u) == 0x80u; };
                while (pos < src.size()) {
                    auto uc = static_cast<unsigned char>(src[pos++]);
                    if (uc == '"') return out;
                    if (uc < 0x20u) return provider_error("unescaped JSON control character");
                    if (uc >= 0x80u) {
                        if (uc >= 0xc2u && uc <= 0xdfu) {
                            if (pos >= src.size() || !is_cont(static_cast<unsigned char>(src[pos])))
                                return provider_error("invalid UTF-8 sequence in JSON string");
                            out.push_back(static_cast<char>(uc));
                            out.push_back(src[pos++]);
                        } else if (uc >= 0xe0u && uc <= 0xefu) {
                            if (pos + 2u > src.size()) return provider_error("truncated UTF-8 sequence in JSON string");
                            auto b1 = static_cast<unsigned char>(src[pos]);
                            auto b2 = static_cast<unsigned char>(src[pos + 1u]);
                            if (!is_cont(b1) || !is_cont(b2) ||
                                (uc == 0xe0u && b1 < 0xa0u) || (uc == 0xedu && b1 >= 0xa0u))
                                return provider_error("invalid UTF-8 sequence in JSON string");
                            out.push_back(static_cast<char>(uc));
                            out.push_back(static_cast<char>(b1));
                            out.push_back(static_cast<char>(b2));
                            pos += 2u;
                        } else if (uc >= 0xf0u && uc <= 0xf4u) {
                            if (pos + 3u > src.size()) return provider_error("truncated UTF-8 sequence in JSON string");
                            auto b1 = static_cast<unsigned char>(src[pos]);
                            auto b2 = static_cast<unsigned char>(src[pos + 1u]);
                            auto b3 = static_cast<unsigned char>(src[pos + 2u]);
                            if (!is_cont(b1) || !is_cont(b2) || !is_cont(b3) ||
                                (uc == 0xf0u && b1 < 0x90u) || (uc == 0xf4u && b1 >= 0x90u))
                                return provider_error("invalid UTF-8 sequence in JSON string");
                            out.push_back(static_cast<char>(uc));
                            out.push_back(static_cast<char>(b1));
                            out.push_back(static_cast<char>(b2));
                            out.push_back(static_cast<char>(b3));
                            pos += 3u;
                        } else {
                            return provider_error("invalid UTF-8 lead byte in JSON string");
                        }
                        continue;
                    }
                    if (uc != '\\') { out.push_back(static_cast<char>(uc)); continue; }
                    if (pos >= src.size()) return provider_error("truncated JSON escape");
                    char e = src[pos++];
                    switch (e) {
                    case '"': case '\\': case '/': out.push_back(e); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        if (pos + 4 > src.size()) return provider_error("truncated JSON unicode escape");
                        unsigned cp = 0;
                        auto [end, ec] = std::from_chars(src.data() + pos, src.data() + pos + 4, cp, 16);
                        if (ec != std::errc{} || end != src.data() + pos + 4) return provider_error("invalid JSON unicode escape");
                        pos += 4;
                        if (cp >= 0xd800u && cp <= 0xdbffu) {
                            if (pos + 6 > src.size() || src[pos] != '\\' || src[pos + 1] != 'u')
                                return provider_error("unpaired high surrogate in JSON unicode escape");
                            unsigned lo = 0;
                            auto [e2, ec2] = std::from_chars(src.data() + pos + 2, src.data() + pos + 6, lo, 16);
                            if (ec2 != std::errc{} || e2 != src.data() + pos + 6 || lo < 0xdc00u || lo > 0xdfffu)
                                return provider_error("invalid low surrogate in JSON unicode escape");
                            cp = 0x10000u + (((cp - 0xd800u) << 10) | (lo - 0xdc00u));
                            pos += 6;
                        } else if (cp >= 0xdc00u && cp <= 0xdfffu) {
                            return provider_error("unpaired low surrogate in JSON unicode escape");
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default: return provider_error("invalid JSON escape");
                    }
                }
                return provider_error("unterminated JSON string");
            }
            auto parse(unsigned depth = 0) -> std::expected<JsonVal, std::string> {
                if (depth > 32) return provider_error("JSON nesting exceeds depth 32");
                skip_ws();
                if (pos >= src.size()) return provider_error("unexpected end of JSON");
                char c = src[pos];
                if (c == '"') { auto s = read_string(); return s ? std::expected<JsonVal, std::string>(JsonVal{JsonVal::Kind::str_v, false, 0, std::move(*s)}) : std::unexpected(s.error()); }
                if (c == 't' && src.substr(pos).starts_with("true")) { pos += 4; return JsonVal{JsonVal::Kind::bool_v, true}; }
                if (c == 'f' && src.substr(pos).starts_with("false")) { pos += 5; return JsonVal{JsonVal::Kind::bool_v, false}; }
                if (c == 'n' && src.substr(pos).starts_with("null")) { pos += 4; return JsonVal{JsonVal::Kind::null_v}; }
                if (c == '[') {
                    ++pos;
                    JsonVal arr{JsonVal::Kind::arr_v};
                    if (take(']')) return arr;
                    for (;;) {
                        auto item = parse(depth + 1);
                        if (!item) return item;
                        arr.arr.push_back(std::move(*item));
                        if (take(']')) return arr;
                        if (!take(',')) return provider_error("expected ',' or ']' in JSON array");
                    }
                }
                if (c == '{') {
                    ++pos;
                    JsonVal obj{JsonVal::Kind::obj_v};
                    if (take('}')) return obj;
                    for (;;) {
                        auto k = read_string();
                        if (!k) return std::unexpected(k.error());
                        if (!take(':')) return provider_error("expected ':' in JSON object");
                        auto v = parse(depth + 1);
                        if (!v) return v;
                        obj.obj.emplace_back(std::move(*k), std::move(*v));
                        if (take('}')) return obj;
                        if (!take(',')) return provider_error("expected ',' or '}' in JSON object");
                    }
                }
                if (c == '-' || (c >= '0' && c <= '9')) {
                    auto start = pos;
                    if (src[pos] == '-') ++pos;
                    if (pos >= src.size() || src[pos] < '0' || src[pos] > '9')
                        return provider_error("invalid JSON number");
                    if (src[pos] == '0') {
                        ++pos;
                        if (pos < src.size() && src[pos] >= '0' && src[pos] <= '9')
                            return provider_error("invalid JSON number leading zero");
                    } else {
                        while (pos < src.size() && src[pos] >= '0' && src[pos] <= '9') ++pos;
                    }
                    bool is_flt = false;
                    if (pos < src.size() && src[pos] == '.') {
                        is_flt = true;
                        ++pos;
                        if (pos >= src.size() || src[pos] < '0' || src[pos] > '9')
                            return provider_error("invalid JSON number fraction");
                        while (pos < src.size() && src[pos] >= '0' && src[pos] <= '9') ++pos;
                    }
                    if (pos < src.size() && (src[pos] == 'e' || src[pos] == 'E')) {
                        is_flt = true;
                        ++pos;
                        if (pos < src.size() && (src[pos] == '+' || src[pos] == '-')) ++pos;
                        if (pos >= src.size() || src[pos] < '0' || src[pos] > '9')
                            return provider_error("invalid JSON number exponent");
                        while (pos < src.size() && src[pos] >= '0' && src[pos] <= '9') ++pos;
                    }
                    if (!is_flt) {
                        std::int64_t iv = 0;
                        auto [e, ec] = std::from_chars(src.data() + start, src.data() + pos, iv);
                        if (ec == std::errc{} && e == src.data() + pos) return JsonVal{JsonVal::Kind::int_v, false, iv};
                    }
                    return JsonVal{JsonVal::Kind::dbl_v, false, 0, std::string(src.substr(start, pos - start))};
                }
                return provider_error("unexpected JSON token");
            }
        };

        auto parse_dial_common(JsonVal const& ob, ParsedProxy& p, SingboxTargetRegistry const& targets) -> void {
            if (auto* dt = ob.get("detour"); dt && dt->kind == JsonVal::Kind::str_v && !dt->sval.empty()) {
                auto res = resolve_sb_target(dt->sval, targets);
                p.detour_is_direct = res.is_direct;
                p.detour_raw = std::move(res.raw_name);
                p.detour = res.is_direct ? std::string{} : std::move(res.kdl_tag);
            }
        }

        auto parse_multiplex(JsonVal const& obj, ParsedProxy& dst) -> void {
            if (auto* mux = obj.get("multiplex"); mux && mux->get("enabled") && mux->get("enabled")->as_bool()) {
                dst.mux_enabled = true;
                if (auto* pr = mux->get("protocol")) dst.mux_protocol = pr->as_str();
                if (auto* mc = mux->get("max_connections"); mc && mc->as_int() && *mc->as_int() > 0) dst.mux_max_connections = static_cast<std::uint32_t>(*mc->as_int());
                if (auto* ms = mux->get("min_streams"); ms && ms->as_int() && *ms->as_int() > 0) dst.mux_min_streams = static_cast<std::uint32_t>(*ms->as_int());
                if (auto* mx = mux->get("max_streams"); mx && mx->as_int() && *mx->as_int() > 0) dst.mux_max_streams = static_cast<std::uint32_t>(*mx->as_int());
                if (auto* pd = mux->get("padding")) dst.mux_padding = pd->as_bool();
                if (auto* ot = mux->get("only_tcp")) dst.mux_only_tcp = ot->as_bool();
            }
        }

        auto parse_transport_block(JsonVal const& ob, ParsedProxy& p) -> void {
            auto* tr = ob.get("transport");
            if (!tr || tr->kind != JsonVal::Kind::obj_v) return;
            auto tt = lower_ascii(get_str(*tr, "type"));
            if (tt == "ws") p.transport = "websocket";
            else if (tt == "http" || tt == "splithttp" || tt == "xhttp") p.transport = "xhttp";
            else p.transport = tt;
            if (auto* pa = tr->get("path")) p.path = pa->as_str();
            if (auto* sn = tr->get("service_name")) p.service_name = sn->as_str();
            auto first_value = [](JsonVal const& v) {
                return v.kind == JsonVal::Kind::arr_v && !v.arr.empty() ? v.arr.front().as_str() : v.as_str();
            };
            if (auto* headers = tr->get("headers")) {
                for (auto const& [name, value] : headers->obj) {
                    if (!equals_lower_ascii(name, "host")) continue;
                    p.host_header = first_value(value);
                    break;
                }
            }
            if (p.host_header.empty())
                if (auto* host = tr->get("host")) p.host_header = first_value(*host);
            if (auto* m = tr->get("mode")) p.xhttp_mode = m->as_str();
            if (auto* med = tr->get("max_early_data"); med && med->as_int() && *med->as_int() > 0)
                p.ws_max_early_data = static_cast<std::uint32_t>(*med->as_int());
            if (auto* edh = tr->get("early_data_header_name")) p.ws_early_data_header_name = edh->as_str();
            if (auto* it = tr->get("idle_timeout")) p.grpc_idle_timeout_ms = parse_duration_ms(it->as_str());
            if (auto* pt = tr->get("ping_timeout")) p.grpc_ping_timeout_ms = parse_duration_ms(pt->as_str());
            if (auto* pws = tr->get("permit_without_stream")) p.grpc_permit_without_stream = pws->as_bool(false);
        }

        auto convert_sip008_list(JsonVal const& arr, ParsedDocument& doc) -> void {
            doc.detected_format = ProviderFormat::sip008_json;
            for (auto const& item : arr.arr) {
                auto* srv = item.get("server"); auto* meth = item.get("method"); auto* pwd = item.get("password");
                auto port = valid_port(item.get("server_port"));
                if (!srv || srv->as_str().empty() || !port || !meth || !pwd) {
                    doc.warnings.push_back("skipped incomplete SIP008 server entry");
                    continue;
                }
                ParsedProxy p{};
                p.protocol = ProxyProtocol::shadowsocks; p.tls_enabled = false;
                p.host = srv->as_str(); p.port = *port; p.method = meth->as_str(); p.secret = pwd->as_str();
                auto raw_tag = clean_display_name(get_str(item, "remarks"));
                if (raw_tag.empty()) raw_tag = clean_display_name(get_str(item, "id"));
                p.tag = sanitize_tag(raw_tag, "ss-" + p.host);
                p.display_name = raw_tag.empty() ? p.tag : raw_tag;
                doc.proxies.push_back(std::move(p));
            }
        }

        auto parse_singbox_proxy(JsonVal const& ob, SingboxTargetRegistry const& targets,
                                 std::vector<std::string>& warnings, bool allow_external_files)
            -> std::expected<ParsedProxy, std::string> {
            auto type = lower_ascii(get_str(ob, "type"));
            auto raw_tag_exact = (ob.get("tag") && ob.get("tag")->kind == JsonVal::Kind::str_v) ? ob.get("tag")->sval : std::string{};
            auto tag_raw = clean_display_name(raw_tag_exact);
            auto assigned_tag = [&](std::string_view fb) -> std::string {
                if (auto it = targets.raw_to_kdl_tag.find(raw_tag_exact); it != targets.raw_to_kdl_tag.end())
                    return it->second;
                return sanitize_tag(tag_raw, fb);
            };
            ParsedProxy p{};
            parse_dial_common(ob, p, targets);

            if (type == "tor") {
                p.protocol = ProxyProtocol::tor; p.tls_enabled = false; p.udp = false;
                p.host = get_str(ob, "server");
                if (p.host.empty()) p.host = "127.0.0.1";
                p.port = valid_port(ob.get("server_port")).value_or(9050);
                if (auto* trc = ob.get("torrc"); trc && trc->kind == JsonVal::Kind::obj_v)
                    if (auto sp = valid_port(trc->get("SocksPort"))) p.port = *sp;
                p.tag = assigned_tag("tor");
                p.display_name = tag_raw.empty() ? p.tag : tag_raw;
                if (ob.get("executable_path") || ob.get("data_directory") || ob.get("extra_args"))
                    warnings.push_back("tor outbound '" + p.tag + "' mapped to external Tor SOCKS5 listener (" + p.host + ":" + std::to_string(p.port) + ")");
                return p;
            }

            auto* srv = ob.get("server");
            auto port = valid_port(ob.get("server_port"));
            if (!srv || srv->as_str().empty() || !port)
                return provider_error("outbound '", tag_raw, "' missing server/server_port");
            p.host = srv->as_str(); p.port = *port;
            p.tag = assigned_tag(type + "-" + p.host);
            p.display_name = tag_raw.empty() ? p.tag : tag_raw;

            if (type == "vless") {
                p.protocol = ProxyProtocol::vless; p.secret = get_str(ob, "uuid"); p.flow = get_str(ob, "flow");
                if (auto enc = get_str(ob, "encryption"); !enc.empty() && lower_ascii(enc) != "none")
                    p.vless_encryption = std::move(enc);
            } else if (type == "trojan") {
                p.protocol = ProxyProtocol::trojan; p.secret = get_str(ob, "password");
            } else if (type == "shadowsocks") {
                p.protocol = ProxyProtocol::shadowsocks; p.tls_enabled = false;
                p.method = get_str(ob, "method"); p.secret = get_str(ob, "password");
                if (auto* uot = ob.get("udp_over_tcp"))
                    p.uot = uot->kind == JsonVal::Kind::obj_v ? (uot->get("enabled") && uot->get("enabled")->as_bool()) : uot->as_bool();
                parse_multiplex(ob, p);
                return p;
            } else if (type == "hysteria2") {
                p.protocol = ProxyProtocol::hysteria2; p.secret = get_str(ob, "password");
                if (auto* obfs = ob.get("obfs")) { p.obfs = get_str(*obfs, "type"); p.obfs_password = get_str(*obfs, "password"); }
                if (auto* sp = ob.get("server_ports")) p.hy2_ports = sb_join_str_or_array(sp, ',');
                if (auto* hi = ob.get("hop_interval")) p.hy2_hop_interval_ms = parse_duration_ms(hi->as_str());
                if (auto* up = ob.get("up_mbps"); up && up->as_int() && *up->as_int() > 0) p.hy2_up_mbps = static_cast<std::uint32_t>(*up->as_int());
                if (auto* dn = ob.get("down_mbps"); dn && dn->as_int() && *dn->as_int() > 0) p.hy2_down_mbps = static_cast<std::uint32_t>(*dn->as_int());
            } else if (type == "snell") {
                p.protocol = ProxyProtocol::snell; p.tls_enabled = false;
                p.secret = first_str(ob, {"psk", "password"});
                if (auto* v = ob.get("version"); v && v->as_int()) {
                    auto iv = *v->as_int();
                    if (iv < 4 || iv > 6) return std::unexpected("unsupported Snell version " + std::to_string(iv) + " on " + p.tag + " (supported: 4, 5, 6)");
                    p.snell_version = static_cast<int>(iv);
                }
                if (auto* om = ob.get("obfs_mode")) p.obfs = lower_ascii(om->as_str());
                if (auto* oh = ob.get("obfs_host")) p.host_header = oh->as_str();
                if (auto* ou = ob.get("obfs_uri")) p.obfs_uri = ou->as_str();
                if (auto* obfs = ob.get("obfs_opts"); obfs && obfs->kind == JsonVal::Kind::obj_v) {
                    if (p.obfs.empty()) p.obfs = lower_ascii(get_str(*obfs, "mode"));
                    if (p.host_header.empty()) p.host_header = get_str(*obfs, "host");
                    if (p.obfs_uri.empty()) p.obfs_uri = get_str(*obfs, "uri");
                }
                if (auto* md = ob.get("mode")) p.snell_mode = lower_ascii(md->as_str());
                p.snell_userkey = first_str(ob, {"userkey", "user_key", "user"});
                if (auto* re = ob.get("reuse")) p.snell_reuse = re->as_bool(true);
                parse_multiplex(ob, p);
                return p;
            } else if (type == "shadowtls") {
                p.protocol = ProxyProtocol::shadowtls; p.tls_enabled = true;
                if (auto* v = ob.get("version"); v && v->as_int() && *v->as_int() != 3)
                    return std::unexpected("unsupported ShadowTLS version " + std::to_string(*v->as_int()) + " on " + p.tag + " (only ShadowTLS v3 is supported)");
                p.secret = get_str(ob, "password");
                p.shadowtls_strict_tls13 = true;
            } else if (type == "tuic") {
                p.protocol = ProxyProtocol::tuic; p.username = get_str(ob, "uuid"); p.secret = get_str(ob, "password");
                p.congestion_control = get_str(ob, "congestion_control"); p.udp_relay_mode = get_str(ob, "udp_relay_mode");
            } else if (type == "anytls") {
                p.protocol = ProxyProtocol::anytls; p.secret = get_str(ob, "password");
            } else if (type == "naive") {
                p.protocol = ProxyProtocol::naive; p.username = get_str(ob, "username"); p.secret = get_str(ob, "password");
                if (auto ok = parse_naive_options(ob, p); !ok) return std::unexpected(ok.error());
            } else if (type == "ssh") {
                p.protocol = ProxyProtocol::ssh; p.tls_enabled = false;
                p.username = get_str(ob, "user"); p.secret = get_str(ob, "password");
                auto pkp = get_str(ob, "private_key_path");
                if (!pkp.empty() && !allow_external_files)
                    return provider_error("external ssh private_key_path is not allowed in untrusted subscription: ", p.tag);
                p.path = !pkp.empty() ? std::move(pkp) : get_str(ob, "private_key");
                p.ssh_private_key_passphrase = get_str(ob, "private_key_passphrase");
                p.ssh_client_version = get_str(ob, "client_version");
                if (auto ok = sb_append_pin_list(ob.get("host_key"), p.certificate_sha256, "host_key"); !ok) return std::unexpected(ok.error());
                return p;
            } else if (type == "socks") {
                p.protocol = ProxyProtocol::socks5; p.tls_enabled = false;
                p.username = get_str(ob, "username"); p.secret = get_str(ob, "password");
            } else if (type == "http") {
                p.protocol = ProxyProtocol::http_connect; p.tls_enabled = false;
                p.username = get_str(ob, "username"); p.secret = get_str(ob, "password");
            } else {
                return provider_error("unsupported sing-box outbound type: ", type);
            }
            if (auto ok = parse_singbox_tls_block(ob, p, allow_external_files); !ok) return std::unexpected(ok.error());
            parse_transport_block(ob, p);
            parse_multiplex(ob, p);
            return p;
        }
    }

    auto parse_singbox_or_sip008(std::string_view body, ProviderFormat hint, bool allow_external_files)
        -> std::expected<ParsedDocument, std::string> {
        JsonDomParser parser{body};
        auto root = parser.parse();
        if (!root) return std::unexpected(root.error());
        parser.skip_ws();
        if (parser.pos != parser.src.size())
            return provider_error("unexpected trailing JSON token");
        ParsedDocument doc{};
        if (hint == ProviderFormat::sip008_json || root->kind == JsonVal::Kind::arr_v || root->get("servers")) {
            auto const* arr = root->kind == JsonVal::Kind::arr_v ? &*root : root->get("servers");
            if (!arr || arr->kind != JsonVal::Kind::arr_v)
                return provider_error("SIP008 JSON expects array or object.servers array");
            convert_sip008_list(*arr, doc);
            if (doc.proxies.empty()) return provider_error("SIP008 JSON contains no valid Shadowsocks servers");
            return doc;
        }
        if (root->kind != JsonVal::Kind::obj_v) return provider_error("sing-box JSON root must be an object");
        SingboxTargetRegistry targets;
        auto peers = bind_singbox_targets(*root, doc, targets);
        if (!peers) return std::unexpected(peers.error());
        if (auto ok = validate_singbox_deprecated(*root); !ok) return std::unexpected(ok.error());
        doc.detected_format = ProviderFormat::singbox_json;
        if (auto* ins = root->get("inbounds"); ins && ins->kind == JsonVal::Kind::arr_v && !ins->arr.empty()) {
            auto const& in0 = ins->arr.front();
            auto it = lower_ascii(get_str(in0, "type"));
            if (it == "mixed" || it == "socks" || it == "http")
                doc.inbound_type = (it == "socks") ? "socks5" : it;
            if (auto lp = valid_port(in0.get("listen_port"))) doc.inbound_port = *lp;
            if (auto itag = clean_display_name(get_str(in0, "tag")); !itag.empty())
                doc.inbound_tag = sanitize_tag(itag, "local-in");
        }
        if (auto ok = parse_singbox_dns_and_http(*root, doc, targets, allow_external_files); !ok) return std::unexpected(ok.error());
        auto format_group_ref = [&](std::string_view raw_ref) -> std::string {
            auto res = resolve_sb_target(raw_ref, targets);
            if (res.is_direct) return "direct";
            if (res.is_block) return "block";
            return (res.raw_name == "direct" || res.raw_name == "block") ? res.kdl_tag : res.raw_name;
        };
        auto* route = root->get("route");
        auto* final = route ? route->get("final") : nullptr;
        if (final && final->kind != JsonVal::Kind::str_v) return provider_error("route.final requires an outbound reference");
        const auto before_proxies = doc.warnings.size();
        auto implicit = !final || final->sval.empty();
        doc.default_outbound_is_direct = implicit;
        if (auto* obs = root->get("outbounds"); obs && obs->kind == JsonVal::Kind::arr_v) {
            doc.builtin_outbounds_only = !obs->arr.empty() && (!root->get("endpoints") || root->get("endpoints")->arr.empty());
            for (auto const& ob : obs->arr) {
                auto type = lower_ascii(get_str(ob, "type"));
                bool first = implicit && &ob == &obs->arr.front();
                if (type == "direct" || type == "block") {
                    if (first) {
                        doc.default_outbound_is_direct = type == "direct";
                        doc.default_outbound_is_block = type == "block";
                        doc.default_outbound_raw = doc.default_outbound = type;
                    }
                    continue;
                }
                doc.builtin_outbounds_only = false;
                if (first) doc.default_outbound_is_direct = false;
                if (type == "selector" || type == "urltest") {
                    ParsedGroup g{};
                    auto raw_exact = (ob.get("tag") && ob.get("tag")->kind == JsonVal::Kind::str_v) ? ob.get("tag")->sval : std::string{};
                    auto raw_gname = clean_display_name(raw_exact);
                    if (raw_gname.empty()) raw_gname = "proxy";
                    g.display_name = raw_gname;
                    if (auto it = targets.raw_to_kdl_tag.find(raw_exact); it != targets.raw_to_kdl_tag.end())
                        g.name = it->second;
                    else
                        g.name = (raw_gname == "direct" || raw_gname == "block") ? (raw_gname + "-group") : raw_gname;
                    g.type = (type == "urltest") ? "url-test" : "selector";
                    if (auto* mems = ob.get("outbounds"); mems && mems->kind == JsonVal::Kind::arr_v) {
                        std::unordered_set<std::string> seen;
                        for (auto const& m : mems->arr) {
                            auto norm = format_group_ref(m.as_str());
                            if (!norm.empty() && seen.insert(norm).second) g.members.push_back(std::move(norm));
                        }
                    }
                    if (auto* df = ob.get("default"); df && !df->as_str().empty())
                        g.selected = format_group_ref(df->as_str());
                    if (auto* iec = ob.get("interrupt_exist_connections")) g.interrupt_exist_connections = iec->as_bool(false);
                    if (auto* u = ob.get("url"); u && !u->as_str().empty()) g.probe_url = u->as_str();
                    if (auto* iv = ob.get("interval")) {
                        if (iv->kind == JsonVal::Kind::int_v) {
                            auto v = iv->ival;
                            auto ms = v <= 0 ? std::int64_t{500} : (v >= 3600 ? std::int64_t{3600000} : v * 1000);
                            g.interval_ms = static_cast<std::uint32_t>(std::clamp<std::int64_t>(ms, 500, 3600000));
                        } else g.interval_ms = parse_duration_ms(iv->as_str());
                    }
                    if (auto* tol = ob.get("tolerance"); tol && tol->as_int())
                        g.tolerance_ms = static_cast<std::uint32_t>(std::clamp<std::int64_t>(*tol->as_int(), 0, 10000));
                    if (first) { doc.default_outbound = g.name; doc.default_outbound_raw = g.display_name; }
                    doc.groups.push_back(std::move(g));
                    continue;
                }
                auto dr = targets.domain_resolver(ob.get("domain_resolver"), "outbounds[].domain_resolver");
                if (!dr) return std::unexpected(dr.error());
                auto p = parse_singbox_proxy(ob, targets, doc.warnings, allow_external_files);
                if (!p && type == "naive") return std::unexpected(p.error());
                if (!p) {
                    if (first) doc.default_outbound_raw = doc.default_outbound = {};
                    doc.warnings.push_back(p.error());
                    continue;
                }
                if (doc.dns_servers.size() > 1 && doc.default_domain_resolver.empty() && dr->empty() &&
                    p->detour_raw.empty() && is_domain_hostname(p->host))
                    return provider_error("outbound '", p->tag, "' requires domain_resolver or route.default_domain_resolver");
                p->domain_resolver = std::move(*dr);
                if (first) { doc.default_outbound = p->tag; doc.default_outbound_raw = p->display_name; }
                doc.proxies.push_back(std::move(*p));
            }
        }
        if (auto* eps = root->get("endpoints"); eps && eps->kind == JsonVal::Kind::arr_v) {
            for (auto const& ep : eps->arr) {
                auto p = parse_singbox_endpoint(ep, targets, allow_external_files, &doc.warnings);
                if (p) doc.proxies.push_back(std::move(*p));
                else {
                    auto type = lower_ascii(get_str(ep, "type"));
                    if (type == "wireguard" || (type == "tailscale" && !doc.tailscale_exits.empty()))
                        return std::unexpected(p.error());
                    doc.warnings.push_back(p.error());
                }
            }
        }
        for (auto const& peer : *peers) {
            auto p = parse_singbox_endpoint(*peer.endpoint, targets, allow_external_files, &doc.warnings, &peer);
            if (!p) return std::unexpected(p.error());
            doc.proxies.push_back(std::move(*p));
        }
        if (doc.proxies.empty() && doc.groups.empty() && doc.warnings.size() != before_proxies)
            return std::unexpected("no supported outbounds or endpoints in sing-box JSON (" + doc.warnings[before_proxies] + ")");
        if (route) {
            if (auto ok = parse_singbox_route(*route, doc, targets); !ok) return std::unexpected(ok.error());
        }
        return doc;
    }
}
