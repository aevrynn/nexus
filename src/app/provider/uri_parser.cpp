module provider;
import std;
import rules.regex;
import :detail;

namespace provider {
    using namespace detail;

    namespace {
        auto parse_query(std::string_view query, bool hysteria2) -> std::vector<std::pair<std::string, std::string>> {
            std::vector<std::pair<std::string, std::string>> kv;
            while (!query.empty()) {
                auto amp = query.find('&');
                auto pair = amp == std::string_view::npos ? query : query.substr(0, amp);
                auto eq = pair.find('=');
                auto key = lower_ascii(percent_decode(pair.substr(0, eq)));
                if (eq != std::string_view::npos)
                    kv.emplace_back(std::move(key), percent_decode(pair.substr(eq + 1)));
                else if ((hysteria2 && !pair.empty()) || GrpcImport::multi_key(key))
                    kv.emplace_back(std::move(key), std::string{});
                if (amp == std::string_view::npos) break;
                query.remove_prefix(amp + 1);
            }
            return kv;
        }

        auto is_truthy(std::string_view v) noexcept -> bool {
            auto l = lower_ascii(v);
            return l == "1" || l == "true" || l == "yes";
        }
    }

    auto parse_subscription_userinfo(std::string_view header) -> std::optional<SubscriptionUserinfo> {
        if (header.empty()) return std::nullopt;
        SubscriptionUserinfo info{};
        bool any = false;
        while (!header.empty()) {
            auto semi = header.find(';');
            auto part = trim(semi == std::string_view::npos ? header : header.substr(0, semi));
            if (auto eq = part.find('='); eq != std::string_view::npos) {
                auto key = lower_ascii(trim(part.substr(0, eq)));
                auto val = trim(part.substr(eq + 1));
                std::uint64_t num = 0;
                bool ok_num = false;
                auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), num);
                if (ec == std::errc{} && ptr == val.data() + val.size()) {
                    ok_num = true;
                } else {
                    double dv = 0.0;
                    auto [dp, dec] = std::from_chars(val.data(), val.data() + val.size(), dv);
                    if (dec == std::errc{} && dp == val.data() + val.size() && std::isfinite(dv) && dv >= 0.0 &&
                        dv < 18446744073709551616.0) {
                        num = static_cast<std::uint64_t>(dv);
                        ok_num = true;
                    }
                }
                if (ok_num) {
                    if (key == "upload") { info.upload = num; any = true; }
                    else if (key == "download") { info.download = num; any = true; }
                    else if (key == "total") { info.total = num; any = true; }
                    else if (key == "expire") { info.expire = num; any = true; }
                }
            }
            if (semi == std::string_view::npos) break;
            header.remove_prefix(semi + 1);
        }
        return any ? std::optional(info) : std::nullopt;
    }

    auto parse_share_uri(std::string_view uri) -> std::expected<ParsedProxy, std::string> {
        uri = trim(uri);
        auto sep = uri.find("://");
        if (sep == std::string_view::npos) return provider_error("missing URI scheme");
        auto scheme = lower_ascii(uri.substr(0, sep));
        auto rest = uri.substr(sep + 3);
        ParsedProxy out{};
        if (scheme == "vless") out.protocol = ProxyProtocol::vless;
        else if (scheme == "trojan") out.protocol = ProxyProtocol::trojan;
        else if (scheme == "ss") { out.protocol = ProxyProtocol::shadowsocks; out.tls_enabled = false; }
        else if (scheme == "hy2" || scheme == "hysteria2") out.protocol = ProxyProtocol::hysteria2;
        else if (scheme == "tuic") out.protocol = ProxyProtocol::tuic;
        else if (scheme == "anytls") out.protocol = ProxyProtocol::anytls;
        else if (scheme == "snell") { out.protocol = ProxyProtocol::snell; out.tls_enabled = false; }
        else if (scheme == "naive+https" || scheme == "naive+h2") { out.protocol = ProxyProtocol::naive; out.naive_protocol = "h2"; }
        else if (scheme == "naive+quic" || scheme == "naive+h3") { out.protocol = ProxyProtocol::naive; out.naive_protocol = "h3"; }
        else if (scheme == "ssh") { out.protocol = ProxyProtocol::ssh; out.tls_enabled = false; }
        else if (scheme == "socks5" || scheme == "socks5h" || scheme == "socks") { out.protocol = ProxyProtocol::socks5; out.tls_enabled = false; }
        else if (scheme == "https" || scheme == "http") { out.protocol = ProxyProtocol::http_connect; out.tls_enabled = (scheme == "https"); }
        else if (scheme == "wg" || scheme == "wireguard") { out.protocol = ProxyProtocol::wireguard; out.tls_enabled = false; }
        else return provider_error("unsupported URI scheme");

        std::string fragment;
        if (auto hash = rest.find('#'); hash != std::string_view::npos) {
            fragment = percent_decode(rest.substr(hash + 1));
            rest = rest.substr(0, hash);
        }
        std::vector<std::pair<std::string, std::string>> query;
        if (auto q = rest.find('?'); q != std::string_view::npos) {
            query = parse_query(rest.substr(q + 1), out.protocol == ProxyProtocol::hysteria2);
            rest = rest.substr(0, q);
        }

        std::string userinfo;
        auto at = rest.rfind('@');
        if (at != std::string_view::npos) {
            userinfo = percent_decode(rest.substr(0, at));
            rest = rest.substr(at + 1);
        }
        std::string authority_hy2_ports;
        if (auto slash = rest.find('/'); slash != std::string_view::npos) rest = rest.substr(0, slash);
        if (out.protocol == ProxyProtocol::hysteria2) {
            auto const rbr = rest.rfind(']');
            auto const colon = rest.rfind(':');
            if (colon != std::string_view::npos && (rbr == std::string_view::npos || colon > rbr)) {
                auto host_part = rest.substr(0, colon);
                auto port_part = rest.substr(colon + 1);
                if (port_part.find_first_of(",-") != std::string_view::npos) {
                    if (host_part.size() >= 2 && host_part.front() == '[' && host_part.back() == ']')
                        host_part = host_part.substr(1, host_part.size() - 2);
                    auto first_end = port_part.find_first_of(",-");
                    auto first_tok = port_part.substr(0, first_end);
                    unsigned pv = 0;
                    auto [pe, pec] = std::from_chars(first_tok.data(), first_tok.data() + first_tok.size(), pv);
                    if (host_part.empty() || pec != std::errc{} || pe != first_tok.data() + first_tok.size() || pv == 0 || pv > 65535)
                        return provider_error("invalid Hysteria2 host:ports");
                    out.host = percent_decode(host_part);
                    out.port = static_cast<std::uint16_t>(pv);
                    authority_hy2_ports = std::string(port_part);
                }
            } else {
                auto host_part = rest;
                if (host_part.size() >= 2 && host_part.front() == '[' && host_part.back() == ']')
                    host_part = host_part.substr(1, host_part.size() - 2);
                if (!host_part.empty()) {
                    out.host = percent_decode(host_part);
                    out.port = 443;
                }
            }
        }
        if (out.host.empty()) {
            auto hp = split_host_port(rest);
            if (!hp) return std::unexpected(hp.error());
            out.host = std::move(hp->first);
            out.port = hp->second;
        }
        out.display_name = clean_display_name(fragment);
        out.tag = sanitize_tag(fragment, scheme + "-" + out.host);
        if (out.display_name.empty()) out.display_name = out.tag;

        auto qget = [&](std::initializer_list<char const*> keys) -> std::string {
            for (auto* k : keys) {
                for (auto it = query.rbegin(); it != query.rend(); ++it) {
                    if (it->first == k && !it->second.empty()) return it->second;
                }
            }
            return {};
        };

        if (out.protocol == ProxyProtocol::shadowsocks) {
            if (!userinfo.contains(':')) {
                auto decoded = base64_decode(userinfo);
                if (!decoded) return provider_error("invalid ss:// userinfo");
                userinfo = std::move(*decoded);
            }
            auto colon = userinfo.find(':');
            if (colon == std::string::npos || colon == 0) return provider_error("invalid ss:// method:password");
            out.method = userinfo.substr(0, colon);
            out.secret = std::move(userinfo).substr(colon + 1);
            if (is_truthy(qget({"uot", "udp-over-tcp", "udp_over_tcp"}))) out.uot = true;
            return out;
        }
        if (out.protocol == ProxyProtocol::wireguard) {
            out.wg_private_key = qget({"privatekey", "private-key"});
            if (out.wg_private_key.empty()) out.wg_private_key = userinfo;
            out.wg_peer_public_key = qget({"publickey", "public-key"});
            out.wg_preshared_key = qget({"presharedkey", "preshared-key"});
            auto addrs = qget({"address"});
            while (!addrs.empty()) {
                auto comma = addrs.find(',');
                auto a = std::string(trim(std::string_view(addrs).substr(0, comma)));
                if (a.contains(':')) out.wg_local_ipv6 = a;
                else if (!a.empty()) out.wg_local_ipv4 = a;
                if (comma == std::string::npos) break;
                addrs.erase(0, comma + 1);
            }
            if (auto m = qget({"mtu"}); !m.empty()) {
                unsigned mv = 0;
                auto [e, ec] = std::from_chars(m.data(), m.data() + m.size(), mv);
                if (ec != std::errc{} || e != m.data() + m.size() || mv < 68 || mv > 1500)
                    return provider_error("invalid WireGuard mtu in wg:// URI");
                out.wg_mtu = static_cast<std::uint16_t>(mv);
            }
            if (auto r = qget({"reserved"}); !r.empty()) {
                auto rv = trim(r);
                if (rv.contains(',')) {
                    std::array<std::uint8_t, 3> bytes{};
                    std::size_t idx = 0;
                    bool ok = true, done = false;
                    while (!rv.empty() && idx < 3) {
                        auto c = rv.find(',');
                        auto tok = trim(rv.substr(0, c));
                        unsigned v = 0;
                        auto [e, ec] = std::from_chars(tok.data(), tok.data() + tok.size(), v);
                        if (tok.empty() || ec != std::errc{} || e != tok.data() + tok.size() || v > 255) { ok = false; break; }
                        bytes[idx++] = static_cast<std::uint8_t>(v);
                        if (c == std::string_view::npos) { done = true; break; }
                        rv.remove_prefix(c + 1);
                    }
                    if (ok && idx == 3 && done) out.wg_reserved = bytes;
                } else if (auto dec = base64_decode(rv); dec && dec->size() == 3) {
                    out.wg_reserved = {
                        static_cast<std::uint8_t>((*dec)[0]),
                        static_cast<std::uint8_t>((*dec)[1]),
                        static_cast<std::uint8_t>((*dec)[2])};
                }
            }
            if (out.wg_private_key.empty() || out.wg_peer_public_key.empty())
                return provider_error("wg:// requires private key and publickey");
            return out;
        }
        if (out.protocol == ProxyProtocol::tuic || out.protocol == ProxyProtocol::naive ||
            out.protocol == ProxyProtocol::socks5 || out.protocol == ProxyProtocol::http_connect ||
            out.protocol == ProxyProtocol::ssh) {
            if (!userinfo.empty()) {
                if (out.protocol == ProxyProtocol::socks5 && !userinfo.contains(':')) {
                    if (auto dec = base64_decode(userinfo); dec && dec->contains(':')) userinfo = std::move(*dec);
                }
                if (auto colon = userinfo.find(':'); colon != std::string::npos) {
                    out.username = userinfo.substr(0, colon);
                    out.secret = userinfo.substr(colon + 1);
                } else if (out.protocol == ProxyProtocol::tuic) {
                    out.secret = std::move(userinfo);
                } else {
                    out.username = std::move(userinfo);
                }
            }
        } else {
            if (userinfo.empty()) return provider_error("empty credential in ", scheme, " URI");
            if (out.protocol == ProxyProtocol::anytls) {
                if (auto colon = userinfo.find(':'); colon != std::string::npos) userinfo = userinfo.substr(colon + 1);
            }
            out.secret = std::move(userinfo);
        }

        out.sni = qget({"sni", "peer"});
        if (out.sni.empty() && out.tls_enabled) out.sni = out.host;
        out.fingerprint = qget({"fp"});
        if (auto alpn_s = qget({"alpn"}); !alpn_s.empty()) {
            std::string_view rest_alpn = alpn_s;
            for (;;) {
                auto comma = rest_alpn.find(',');
                auto tok = trim(rest_alpn.substr(0, comma));
                if (!tok.empty()) out.alpn.emplace_back(tok);
                if (comma == std::string_view::npos) break;
                rest_alpn.remove_prefix(comma + 1);
            }
        }
        constexpr std::array<std::string_view, 9> kPinKeys{
            "host-key-sha256", "host_key_sha256", "certificate-sha256", "certificate_sha256",
            "certificate-public-key-sha256", "certificate_public_key_sha256", "pinsha256", "pcs", "hpkp"
        };
        for (auto const& [k, v] : query) {
            if (v.empty() || !std::ranges::contains(kPinKeys, std::string_view(k))) continue;
            std::string_view rest_pins = v;
            for (;;) {
                auto comma = rest_pins.find(',');
                auto tok = trim(rest_pins.substr(0, comma));
                if (!tok.empty()) out.certificate_sha256.emplace_back(tok);
                if (comma == std::string_view::npos) break;
                rest_pins.remove_prefix(comma + 1);
            }
        }
        out.flow = qget({"flow"});
        out.reality_public_key = qget({"pbk"});
        out.reality_short_id = qget({"sid"});
        out.reality_mldsa65_verify = qget({"pqv", "mldsa65verify", "mldsa65-verify"});
        if (out.protocol == ProxyProtocol::vless) {
            auto enc = qget({"encryption"});
            if (!enc.empty() && lower_ascii(enc) != "none") out.vless_encryption = std::move(enc);
        }
        if (is_truthy(qget({"insecure", "allowinsecure"}))) out.skip_cert_verify = true;
        auto sec = lower_ascii(qget({"security"}));
        if (sec == "none") out.tls_enabled = false;
        else if (sec == "tls" || sec == "reality" || is_truthy(qget({"tls"}))) out.tls_enabled = true;
        if (out.protocol == ProxyProtocol::socks5 && out.tls_enabled)
            return provider_error("TLS over SOCKS5 is not supported: ", out.tag);

        if (GrpcImport::is_grpc(query)) {
            GrpcImport grpc;
            if (auto ok = grpc.accept(query); !ok) return std::unexpected(std::move(ok.error()));
            out.transport = "grpc";
            out.service_name = std::move(grpc.service_name);
        } else {
            auto rt = lower_ascii(qget({"type"}));
            out.transport = rt == "ws" ? "websocket" : (rt == "splithttp" ? "xhttp" : rt);
            out.path = qget({"path", "servicename", "service-name"});
            out.service_name = qget({"servicename", "service-name"});
            out.xhttp_mode = qget({"mode"});
        }
        out.host_header = qget({"host", "authority"});
        if (auto ed = qget({"ed"}); !ed.empty()) {
            std::uint32_t v = 0;
            auto [e, ec] = std::from_chars(ed.data(), ed.data() + ed.size(), v);
            if (ec == std::errc{} && e == ed.data() + ed.size()) out.ws_max_early_data = v;
        }
        if (auto eh = qget({"eh"}); !eh.empty()) out.ws_early_data_header_name = std::move(eh);
        out.obfs = qget({"obfs"});
        out.obfs_password = qget({"obfs-password"});
        if (out.protocol == ProxyProtocol::hysteria2) {
            bool mode_seen = false, password_seen = false;
            for (auto const& [key, value] : query) {
                if ((key == "obfs" && std::exchange(mode_seen, true)) ||
                    (key == "obfs-password" && std::exchange(password_seen, true)))
                    return provider_error("skipped ambiguous Hysteria2 obfs parameters on ", out.tag);
                if ((key == "mimic" || key == "mimic.enabled") && !mimic_disabled(value))
                    return provider_error("skipped unsupported Hysteria2 Mimic on ", out.tag);
            }
            // The official Hysteria client treats "plain" as no obfuscation.
            if (equals_lower_ascii(out.obfs, "plain")) out.obfs.clear();
            if (auto ok = validate_hysteria2(out); !ok) return std::unexpected(ok.error());
            out.hy2_ports = qget({"mport", "ports"});
            if (out.hy2_ports.empty() && !authority_hy2_ports.empty()) out.hy2_ports = std::move(authority_hy2_ports);
            auto parse_u32 = [](std::string_view s) -> std::uint32_t {
                std::uint32_t v = 0;
                auto [e, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
                return (ec == std::errc{} && e > s.data()) ? v : 0;
            };
            if (auto hi_ms = qget({"hop-interval-ms", "hop_interval_ms"}); !hi_ms.empty()) {
                if (auto v = parse_u32(hi_ms); v > 0) out.hy2_hop_interval_ms = v;
            } else if (auto hi = qget({"hop-interval", "hop_interval"}); !hi.empty()) {
                if (auto v = parse_u32(hi); v > 0)
                    out.hy2_hop_interval_ms = static_cast<std::uint32_t>(std::min<std::uint64_t>(std::uint64_t(v) * 1000ull, 86400000ull));
            }
            auto parse_bw = [](std::string_view s) -> std::uint32_t {
                s = trim(s);
                std::size_t n_end = 0;
                while (n_end < s.size() && ((s[n_end] >= '0' && s[n_end] <= '9') || s[n_end] == '.')) ++n_end;
                if (n_end == 0) return 0;
                double v = 0.0;
                auto [e, ec] = std::from_chars(s.data(), s.data() + n_end, v);
                if (ec != std::errc{} || e != s.data() + n_end || !(v > 0.0)) return 0;
                auto unit = lower_ascii(trim(s.substr(n_end)));
                if (unit.starts_with("g")) v *= 1000.0;
                else if (unit.starts_with("k")) v = std::max(1.0, v / 1000.0);
                return static_cast<std::uint32_t>(std::min(v, 1000000.0));
            };
            out.hy2_up_mbps = parse_bw(qget({"upmbps", "up"}));
            out.hy2_down_mbps = parse_bw(qget({"downmbps", "down"}));
        }
        out.congestion_control = qget({"congestion_control", "cc"});
        out.udp_relay_mode = qget({"udp_relay_mode"});
        if (out.protocol == ProxyProtocol::snell) {
            auto v = qget({"version", "v"});
            if (v == "6") out.snell_version = 6;
            else if (v == "4") out.snell_version = 4;
            else out.snell_version = 5;
            out.obfs_password = out.host_header = qget({"obfs-host", "obfs_host"});
            out.obfs_uri = qget({"obfs-uri", "obfs_uri"});
            out.snell_mode = lower_ascii(qget({"mode"}));
            out.snell_userkey = qget({"userkey", "user_key", "user-key"});
            if (auto r = qget({"reuse"}); !r.empty()) out.snell_reuse = is_truthy(r);
        }
        if (out.protocol == ProxyProtocol::ssh) {
            out.method = qget({"cipher"});
            out.path = qget({"private-key-file", "private_key_file", "private-key", "key"});
            out.ssh_client_version = qget({"client-version", "client_version"});
        }
        if (out.protocol == ProxyProtocol::naive) {
            if (auto p = qget({"padding"}); !p.empty()) out.padding = is_truthy(p);
        }
        return out;
    }

    static auto apply_filter_impl(std::vector<ParsedProxy>& proxies, ProviderFilter const& filter, ParsedDocument* doc)
        -> std::expected<void, std::string> {
        std::vector<rules::BoundedRegex> inc_list, exc_list;
        auto add_patterns = [](std::span<std::string const> many,
                               std::vector<rules::BoundedRegex>& dst, std::string_view label)
            -> std::expected<void, std::string> {
            for (auto const& pat : many) {
                if (pat.empty()) continue;
                auto compiled = compile_filter_regex(pat);
                if (!compiled) return provider_error("invalid provider ", label, " filter regex");
                for (auto& re : *compiled) dst.push_back(std::move(re));
            }
            return {};
        };
        if (auto ok = add_patterns(filter.include_regexes, inc_list, "include"); !ok) return ok;
        if (auto ok = add_patterns(filter.exclude_regexes, exc_list, "exclude"); !ok) return ok;
        std::vector<ParsedProxy> kept;
        std::unordered_set<std::string> used_tags;
        kept.reserve(proxies.size());
        used_tags.reserve(proxies.size());
        auto include = [&](auto const& p) {
            auto matches = [&](auto const& re) {
                return (!p.display_name.empty() && re.search(p.display_name)) || re.search(p.tag);
            };
            return (inc_list.empty() || std::ranges::any_of(inc_list, matches)) && !std::ranges::any_of(exc_list, matches);
        };
        std::unordered_map<std::string, std::string> renamed;
        auto assign = [&](std::string& tag) {
            auto base = sanitize_tag(filter.tag_prefix + tag, "proxy-node");
            std::string unique = base;
            for (unsigned n = 2; !used_tags.insert(unique).second; ++n)
                unique = std::format("{}-{}", base, n);
            if (doc && tag != unique) renamed.emplace(tag, unique);
            tag = std::move(unique);
        };
        std::unordered_set<std::string> exit_parents;
        for (auto& p : proxies) {
            if (!include(p)) continue;
            if (doc && !doc->tailscale_exits.empty() && p.protocol == ProxyProtocol::tailscale)
                exit_parents.emplace(p.tag);
            assign(p.tag);
            if (!filter.detour.empty() && p.detour.empty()) p.detour = filter.detour;
            kept.push_back(std::move(p));
        }
        if (doc) {
            for (auto& view : doc->tailscale_exits) {
                if (!exit_parents.contains(view.endpoint_tag))
                    return provider_error("filtered out the Tailscale endpoint for ", view.display_name);
                if (!include(view)) return provider_error("filtered out a referenced Tailscale exit: ", view.display_name);
                assign(view.tag);
            }
            auto remap = [&](std::string& tag) {
                if (auto it = renamed.find(tag); it != renamed.end()) tag = it->second;
            };
            if (!renamed.empty()) {
                for (auto& p : kept) remap(p.detour);
                for (auto& ds : doc->dns_servers) remap(ds.endpoint_tag);
                for (auto& view : doc->tailscale_exits) remap(view.endpoint_tag);
            }
        }
        proxies = std::move(kept);
        return {};
    }

    auto apply_filter(std::vector<ParsedProxy>& proxies, ProviderFilter const& filter)
        -> std::expected<void, std::string> {
        return apply_filter_impl(proxies, filter, nullptr);
    }

    auto detail::apply_document_filter(ParsedDocument& doc, ProviderFilter const& filter)
        -> std::expected<void, std::string> {
        return apply_filter_impl(doc.proxies, filter, &doc);
    }
}

namespace provider::detail {
    auto parse_uri_list(std::string_view body, bool was_base64) -> std::expected<ParsedDocument, std::string> {
        ParsedDocument doc{};
        doc.detected_format = was_base64 ? ProviderFormat::base64_uri : ProviderFormat::uri_list;
        std::size_t line_number = 0;
        while (!body.empty()) {
            ++line_number;
            auto nl = body.find('\n');
            auto line = trim(nl == std::string_view::npos ? body : body.substr(0, nl));
            body = nl == std::string_view::npos ? std::string_view{} : body.substr(nl + 1);
            if (line.empty() || line.starts_with('#')) continue;
            if (line.size() >= 9 && lower_ascii(line.substr(0, 9)) == "plugin://")
                return provider_error("subscriptions cannot install plugins");
            auto p = parse_share_uri(line);
            if (p) doc.proxies.push_back(std::move(*p));
            else if (hysteria2_uri(line))
                doc.warnings.push_back("Hysteria2 URI line " + std::to_string(line_number) + ": " + p.error());
            else doc.warnings.push_back("URI line " + std::to_string(line_number) + ": " + p.error());
        }
        if (doc.proxies.empty() && doc.warnings.empty())
            return provider_error("subscription contains no proxy URIs");
        if (doc.proxies.empty())
            return std::unexpected("no supported proxies found (" + doc.warnings.front() + ")");
        return doc;
    }
}
