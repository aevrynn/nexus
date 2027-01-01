// Stage 4a: SimpleDNS v2 emission (0 dead toggles, no 240 cap, per-server TargetRef detours).
module provider.workspace_compose;
import std;
import provider.kdl_escape;
import config;
import glaze;
import platform.ip_address;
import provider.secret_file;
import :detail;

namespace provider::ws_detail {
    namespace {
        struct ParsedDnsServer {
            std::string type, host, path;
            std::uint16_t port = 0;
            bool is_ip = false, encrypted = false;
        };

        auto parse_dns_url(std::string_view raw) -> std::optional<ParsedDnsServer> {
            auto s = trim(raw);
            if (s.empty()) return std::nullopt;
            auto l = lower_ascii(s);
            if (l == "local" || l == "system") return ParsedDnsServer{.type = "local"};
            if (l == "dhcp" || l == "mdns") return ParsedDnsServer{.type = l};
            ParsedDnsServer out{};
            std::string_view rest = s;
            if (auto sep = s.find("://"); sep != std::string_view::npos) {
                auto scheme = lower_ascii(s.substr(0, sep));
                rest = s.substr(sep + 3);
                if (scheme == "udp") out.type = "udp";
                else if (scheme == "tcp") out.type = "tcp";
                else if (scheme == "tls" || scheme == "dot") { out.type = "tls"; out.encrypted = true; }
                else if (scheme == "https" || scheme == "doh") { out.type = "https"; out.encrypted = true; }
                else if (scheme == "quic" || scheme == "doq") { out.type = "quic"; out.encrypted = true; }
                else if (scheme == "https3" || scheme == "h3" || scheme == "doh3") { out.type = "https3"; out.encrypted = true; }
                else return std::nullopt;
            } else {
                out.type = "udp";
            }
            if (auto slash = rest.find('/'); slash != std::string_view::npos) {
                out.path = std::string(rest.substr(slash));
                rest = rest.substr(0, slash);
            }
            if (auto hp = platform::split_host_port(rest, false)) {
                out.host = std::string(hp->host);
                out.port = hp->port;
            } else {
                std::string_view h = rest;
                if (h.starts_with('[') && h.ends_with(']') && h.size() > 2) h = h.substr(1, h.size() - 2);
                out.host = std::string(h);
            }
            if (out.host.empty()) return std::nullopt;
            out.is_ip = platform::parse_ip_address(out.host).has_value();
            if ((!out.is_ip && !is_valid_hostname(out.host)) || (out.encrypted && out.host.contains(':'))) return std::nullopt;
            return out;
        }

        auto is_host_pattern(std::string_view h) -> bool {
            if (h.starts_with("*.")) return is_valid_hostname(h.substr(2));
            if (h.starts_with('.')) return is_valid_hostname(h.substr(1));
            return is_valid_hostname(h);
        }

        auto emit_dns_server_node(ComposeContext& ctx, kdl_emit::Writer& os, std::string_view name,
                                  ParsedDnsServer srv, std::string_view detour, std::string_view bootstrap_name) -> void {
            if (srv.type == "local" || srv.type == "dhcp" || srv.type == "mdns") {
                os << "    server " << kdl_emit::Quoted(name) << " type=" << kdl_emit::Quoted(srv.type);
                if (srv.type == "local" && ctx.host.platform == "android" && !ctx.host.android.dns_bridge_socket_path.empty())
                    os << " bridge-socket=" << kdl_emit::Quoted(ctx.host.android.dns_bridge_socket_path);
                os << '\n';
                return;
            }
            if (!detour.empty() && detour != "direct" && !ctx.datagram_capable_tags.contains(std::string(detour))) {
                if (srv.type == "udp") srv.type = "tcp";
                else if (srv.type == "quic" || srv.type == "https3") {
                    ctx.warnings.push_back("DNS server '" + std::string(name) + "' upgraded from " + srv.type + " to https for non-datagram detour");
                    srv.type = "https";
                    if (srv.path.empty()) srv.path = "/dns-query";
                }
            }
            os << "    server " << kdl_emit::Quoted(name) << " type=" << kdl_emit::Quoted(srv.type) << " host=" << kdl_emit::Quoted(srv.host);
            if (srv.port != 0) os << " port=" << srv.port;
            if (srv.encrypted) {
                os << " server-name=" << kdl_emit::Quoted(srv.host);
                if (!ctx.resolved_ca_file.empty()) os << " ca-file=" << kdl_emit::Quoted(ctx.resolved_ca_file);
                if ((srv.type == "https" || srv.type == "https3") && !srv.path.empty())
                    os << " path=" << kdl_emit::Quoted(srv.path);
            }
            if (!srv.is_ip && !bootstrap_name.empty()) os << " domain-resolver=" << kdl_emit::Quoted(bootstrap_name);
            if (!detour.empty()) os << " detour=" << kdl_emit::Quoted(detour);
            os << '\n';
        }

        auto coerce_fakeip_v4(std::string_view raw, std::vector<std::string>& warnings) -> std::string {
            auto s = trim(raw);
            auto slash = s.find('/');
            auto ip = slash == std::string_view::npos ? std::nullopt : platform::parse_ip_address(s.substr(0, slash));
            unsigned pfx = 0; bool ok_pfx = false;
            if (slash != std::string_view::npos) {
                auto ps = s.substr(slash + 1);
                auto [e, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), pfx);
                ok_pfx = !ps.empty() && ec == std::errc{} && e == ps.data() + ps.size();
            }
            if (!ip || ip->size != 4 || !ok_pfx || pfx > 32) {
                if (!s.empty()) warnings.push_back("invalid fake_ip_v4_pool '" + std::string(s) + "', using 198.18.0.0/16");
                return "198.18.0.0/16";
            }
            unsigned orig = pfx;
            pfx = std::clamp(pfx, 8u, 30u);
            if (pfx != orig) warnings.push_back("fake_ip_v4_pool prefix /" + std::to_string(orig) + " coerced to /" + std::to_string(pfx));
            std::uint32_t addr = (std::uint32_t(ip->bytes[0]) << 24) | (std::uint32_t(ip->bytes[1]) << 16) |
                                 (std::uint32_t(ip->bytes[2]) << 8) | std::uint32_t(ip->bytes[3]);
            addr &= ~((std::uint32_t{1} << (32u - pfx)) - 1u);
            return std::format("{}.{}.{}.{}/{}", (addr >> 24) & 0xffu, (addr >> 16) & 0xffu, (addr >> 8) & 0xffu, addr & 0xffu, pfx);
        }

        auto validate_fakeip_v6(std::string_view raw, std::vector<std::string>& warnings) -> std::string {
            auto s = trim(raw);
            if (s.empty()) return {};
            auto slash = s.find('/');
            if (slash == std::string_view::npos) { warnings.push_back("ignored invalid fake_ip_v6_pool"); return {}; }
            auto ip = platform::parse_ip_address(s.substr(0, slash));
            unsigned pfx = 0; auto ps = s.substr(slash + 1);
            auto [e, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), pfx);
            auto ok_v6 = [](std::array<std::uint8_t, 16> const& b, unsigned p) noexcept {
                if (p > 96) return false;
                if (p >= 7 && (b[0] & 0xfeu) == 0xfcu) return true;
                if (p >= 48 && b[0] == 0x20u && b[1] == 0x01u && b[2] == 0x00u && b[3] == 0x02u && b[4] == 0x00u && b[5] == 0x00u) return true;
                return p >= 64 && b[0] == 0x01u && std::ranges::all_of(std::span(b).subspan(1, 7), [](std::uint8_t x) noexcept { return x == 0u; });
            };
            if (!ip || ip->size != 16 || ec != std::errc{} || e != ps.data() + ps.size() || !ok_v6(ip->bytes, pfx)) {
                warnings.push_back("ignored invalid fake_ip_v6_pool '" + std::string(s) + "'"); return {};
            }
            for (unsigned bit = pfx; bit < 128; ++bit)
                if (ip->bytes[bit / 8] & (0x80u >> (bit % 8))) { warnings.push_back("ignored fake_ip_v6_pool with host bits '" + std::string(s) + "'"); return {}; }
            return std::string(s);
        }

        auto normalize_dns_strategy(std::string_view raw) -> std::string_view {
            std::string s = lower_ascii(trim(raw));
            std::ranges::replace(s, '-', '_');
            if (s == "prefer_ipv6") return "prefer_ipv6";
            if (s == "ipv4_only") return "ipv4_only";
            return (s == "ipv6_only") ? "ipv6_only" : "prefer_ipv4";
        }

        auto valid_hex64(std::string_view s) noexcept -> bool {
            return s.size() == 64 && std::ranges::all_of(s, [](char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            });
        }

        auto extract_raw_dns_servers(glaze::KdlDocument const& doc, std::unordered_set<std::string>& all_tags) -> std::string {
            auto const& nodes = (doc.size() == 1 && doc.front().name == "dns") ? doc.front().children : doc;
            auto arg0 = [](glaze::KdlNode const& n) -> std::string {
                if (!n.arguments.empty()) if (auto* s = std::get_if<std::string>(&n.arguments[0].data)) return *s;
                return {};
            };
            std::string def_srv, final_srv, first_srv;
            for (auto const& n : nodes) {
                if (n.name == "default" && def_srv.empty()) def_srv = arg0(n);
                else if (n.name == "final" && final_srv.empty()) final_srv = arg0(n);
                else if (n.name == "servers") {
                    for (auto const& ch : n.children) {
                        auto t = arg0(ch);
                        if (!t.empty()) {
                            all_tags.insert(t);
                            if (first_srv.empty()) first_srv = std::move(t);
                        }
                    }
                }
            }
            return !def_srv.empty() ? def_srv : (!final_srv.empty() ? final_srv : first_srv);
        }
    }

    auto parse_domain_expr(std::string_view raw) -> std::optional<DomainAtom> {
        auto s = trim(raw);
        if (s.empty()) return std::nullopt;
        if (s.starts_with("full:")) { auto v = lower_ascii(trim(s.substr(5))); return is_valid_hostname(v) ? std::optional(DomainAtom{"domain", std::move(v)}) : std::nullopt; }
        if (s.starts_with("domain:")) { auto v = lower_ascii(trim(s.substr(7))); return is_valid_hostname(v) ? std::optional(DomainAtom{"domain-suffix", std::move(v)}) : std::nullopt; }
        if (s.starts_with("keyword:")) { auto v = lower_ascii(trim(s.substr(8))); return !v.empty() ? std::optional(DomainAtom{"domain-keyword", std::move(v)}) : std::nullopt; }
        if (s.starts_with("regexp:") || s.starts_with("regex:")) { auto v = trim(s.substr(s.find(':') + 1)); return !v.empty() ? std::optional(DomainAtom{"domain-regex", std::string(v)}) : std::nullopt; }
        if (s.starts_with("*.")) { auto v = lower_ascii(s); return is_valid_hostname(std::string_view(v).substr(2)) ? std::optional(DomainAtom{"domain-wildcard", std::move(v)}) : std::nullopt; }
        if (s.contains(':')) return std::nullopt;
        auto v = lower_ascii(s);
        return is_valid_hostname(v) ? std::optional(DomainAtom{"domain-suffix", std::move(v)}) : std::nullopt;
    }

    auto prepare_workspace_http_client_tags(ComposeContext& ctx) -> std::expected<void, std::string> {
        ctx.http_client_kdl_tag_by_raw.clear();
        std::unordered_set<std::string> seen_raw, used_kdl;
        for (auto const& hc : ctx.ws.http_clients) {
            if (trim(hc.tag).empty())
                return provider_error("invalid empty workspace http_client tag");
            auto san = sanitize_tag(hc.tag, {});
            if (san.empty())
                return provider_error("invalid workspace http_client tag '", hc.tag, "'");
            if (!seen_raw.insert(hc.tag).second)
                return provider_error("duplicate workspace http_client tag '", hc.tag, "'");
            if (san == hc.tag) {
                used_kdl.insert(san);
                ctx.http_client_kdl_tag_by_raw.emplace(hc.tag, san);
            }
        }
        for (auto const& hc : ctx.ws.http_clients) {
            if (ctx.http_client_kdl_tag_by_raw.contains(hc.tag)) continue;
            auto base = sanitize_tag(hc.tag, {});
            std::string cand = base;
            for (unsigned n = 2; !used_kdl.insert(cand).second; ++n)
                cand = base + "-" + std::to_string(n);
            ctx.http_client_kdl_tag_by_raw.emplace(hc.tag, std::move(cand));
        }
        return {};
    }

    auto valid_ruleset_asset(ComposeContext const& ctx, WorkspaceRuleSetAsset const& a, bool is_dns, std::string& why) -> bool {
        if (a.tag.empty() || a.tag.size() > 63) { why = "invalid tag"; return false; }
        auto fmt = lower_ascii(a.format);
        if (fmt.empty()) fmt = "nxmm";
        if (fmt != "kdl" && fmt != "beve" && fmt != "srs" && fmt != "nxmm" && fmt != "json" &&
            fmt != "domain-list" && fmt != "ipcidr-list" && fmt != "classical" && fmt != "adguard") { why = "unsupported format"; return false; }
        if (is_dns && fmt == "ipcidr-list") { why = "ipcidr-list unsupported in DNS rules"; return false; }
        if (lower_ascii(a.source_type) == "remote") {
            if (!a.url.starts_with("https://") || a.url.size() > 2048) { why = "remote rule-set requires https:// URL"; return false; }
            if (!a.sha256.empty() && !valid_hex64(a.sha256)) { why = "invalid sha256 hex"; return false; }
            bool has_ca = !ctx.resolved_ca_file.empty();
            bool has_dr = !ctx.direct_dns_primary.empty();
            auto eff_hc = !a.http_client.empty() ? a.http_client : ctx.ws.default_http_client;
            if (!eff_hc.empty()) {
                for (auto const& hc : ctx.ws.http_clients) {
                    if (hc.tag == eff_hc) {
                        if (!hc.ca_file.empty() && is_host_absolute_path(hc.ca_file)) has_ca = true;
                        if (!hc.domain_resolver.empty() && ctx.emitted_dns_server_tags.contains(hc.domain_resolver))
                            has_dr = true;
                        break;
                    }
                }
            }
            if (!has_ca || !has_dr) { why = "remote rule-set requires CA file and DNS resolver"; return false; }
            return true;
        }
        if (a.path.empty()) { why = "local rule-set missing path"; return false; }
        return true;
    }

    auto emit_ruleset_decl(ComposeContext const& ctx, kdl_emit::Writer& os, WorkspaceRuleSetAsset const& a,
                           bool is_dns, bool& has_remote) -> void {
        auto fmt = lower_ascii(a.format);
        if (fmt.empty()) fmt = "nxmm";
        if (lower_ascii(a.source_type) == "remote") {
            has_remote = true;
            os << "    " << kdl_emit::Quoted(a.tag) << " url=" << kdl_emit::Quoted(a.url) << " format=" << kdl_emit::Quoted(fmt);
            if (!a.http_client.empty()) {
                auto it = ctx.http_client_kdl_tag_by_raw.find(a.http_client);
                if (it != ctx.http_client_kdl_tag_by_raw.end())
                    os << " http-client=" << kdl_emit::Quoted(it->second);
            }
            (void)is_dns;
            if (!a.sha256.empty()) os << " sha256=" << kdl_emit::Quoted(a.sha256);
            if (a.update_interval_ms >= 1000 && a.update_interval_ms <= 86400000) os << " update-interval-ms=" << a.update_interval_ms;
            os << '\n';
        } else {
            os << "    " << kdl_emit::Quoted(a.tag) << " path=" << kdl_emit::Quoted(a.path) << " format=" << kdl_emit::Quoted(fmt) << '\n';
        }
    }

    auto emit_dns_block(ComposeContext& ctx, WorkspaceRoutingScheme const& scheme,
                        std::string_view resolved_default_tag,
                        kdl_emit::Writer& dns_out, bool& dns_has_remote) -> std::expected<void, std::string> {
        bool is_android = (ctx.host.platform == "android");
        bool android_protect = is_android && !ctx.host.android.protect_socket_path.empty();
        std::set<std::string> ref_dns_sets;

        if (lower_ascii(ctx.ws.dns.mode) == "raw_kdl" && !trim(ctx.ws.dns.raw_kdl).empty()) {
            auto doc = glaze::read_kdl_document(ctx.ws.dns.raw_kdl);
            if (!doc) return provider_error("invalid dns.raw_kdl syntax");
            bool wrapped = doc->size() == 1 && doc->front().name == "dns";
            std::string_view raw = ctx.ws.dns.raw_kdl;
            std::string augmented;
            if (ctx.android_mesh_dns || !ctx.mesh_resolvers.empty()) {
                if (auto ok = apply_android_mesh_dns(ctx, wrapped ? doc->front().children : *doc); !ok) return ok;
                auto rendered = glaze::write_kdl_document(*doc);
                if (!rendered) return provider_error("failed to serialize Android mesh DNS");
                augmented = std::move(*rendered);
                raw = augmented;
            }
            if (wrapped) dns_out << raw << (raw.ends_with('\n') ? "" : "\n");
            else dns_out << "dns {\n" << raw << "\n}\n";
            ctx.dns_emitted = true;
            ctx.direct_dns_primary = extract_raw_dns_servers(*doc, ctx.emitted_dns_server_tags);
            return {};
        }

        auto const& sd = ctx.ws.dns.simple;
        kdl_emit::Writer dns_servers_os, dns_rules_os;
        std::unordered_set<std::string> used_server_names{"bootstrap", "static-hosts"};
        auto boot_srv = parse_dns_url(sd.bootstrap_dns.empty() ? std::string_view("223.5.5.5") : std::string_view(sd.bootstrap_dns));
        if (!boot_srv || !boot_srv->is_ip) boot_srv = ParsedDnsServer{.type = "udp", .host = "223.5.5.5", .port = 53, .is_ip = true};
        emit_dns_server_node(ctx, dns_servers_os, "bootstrap", *boot_srv, (android_protect && boot_srv->encrypted) ? "direct" : "", "");
        ctx.emitted_dns_server_tags.insert("bootstrap");
        if (ctx.android_mesh_dns) {
            used_server_names.emplace(mesh_resolver);
            ctx.emitted_dns_server_tags.emplace(mesh_resolver);
            emit_dns_server_node(ctx, dns_servers_os, mesh_resolver, ParsedDnsServer{.type = "local"}, {}, {});
        }

        std::vector<std::string> host_rules;
        if (!sd.hosts.empty() || sd.use_system_hosts) {
            kdl_emit::Writer hos;
            std::error_code ec;
            bool sys_hosts = sd.use_system_hosts && std::filesystem::is_regular_file("/etc/hosts", ec) && !ec;
            std::size_t entries = 0;
            auto push_hrule = [&](std::string const& hk) {
                if (hk.starts_with("*.")) host_rules.push_back("domain-wildcard=" + kdl_quote_v2(hk));
                else if (hk.starts_with('.')) host_rules.push_back("domain-suffix=" + kdl_quote_v2(hk.substr(1)));
                else host_rules.push_back("domain=" + kdl_quote_v2(hk));
            };
            for (auto const& [k, rv] : sd.hosts) {
                auto hk = lower_ascii(trim(k));
                if (hk.empty() || !is_host_pattern(hk)) continue;
                std::vector<std::string_view> vals;
                if (auto* s = std::get_if<std::string>(&rv)) {
                    for (std::string_view rest = trim(*s); !rest.empty();) {
                        auto c = rest.find(',');
                        if (auto tok = trim(rest.substr(0, c)); !tok.empty()) vals.push_back(tok);
                        if (c == std::string_view::npos) break;
                        rest.remove_prefix(c + 1);
                    }
                } else if (auto* arr = std::get_if<std::vector<std::string>>(&rv)) {
                    for (auto const& x : *arr) if (auto tok = trim(x); !tok.empty()) vals.push_back(tok);
                }
                if (vals.empty()) continue;
                if (std::ranges::all_of(vals, [](auto v) { return platform::parse_ip_address(v).has_value(); })) {
                    std::string ips;
                    for (std::size_t i = 0; i < vals.size(); ++i) { if (i) ips.push_back(','); ips += vals[i]; }
                    hos << "      entry host=" << kdl_emit::Quoted(hk) << " ip=" << kdl_emit::Quoted(ips) << '\n';
                    push_hrule(hk); ++entries;
                } else if (vals.size() == 1 && is_valid_hostname(vals.front())) {
                    hos << "      entry host=" << kdl_emit::Quoted(hk) << " cname=" << kdl_emit::Quoted(vals.front()) << '\n';
                    push_hrule(hk); ++entries;
                }
            }
            if (sys_hosts || entries > 0) {
                ctx.emitted_dns_server_tags.insert("static-hosts");
                dns_servers_os << "    server \"static-hosts\" type=\"hosts\"" << (sys_hosts ? " file=\"/etc/hosts\"" : "");
                if (entries > 0) dns_servers_os << " {\n" << hos.view() << "    }\n"; else dns_servers_os << '\n';
            }
        }

        std::vector<std::string> direct_list = sd.direct_dns.empty() ? std::vector<std::string>{"223.5.5.5"} : sd.direct_dns;
        int didx = 0;
        for (auto const& raw : direct_list) {
            auto parsed = parse_dns_url(raw);
            if (!parsed) { ctx.warnings.push_back("skipped invalid direct_dns: " + raw); continue; }
            std::string sname = "direct-dns-" + std::to_string(didx++);
            used_server_names.insert(sname);
            ctx.emitted_dns_server_tags.insert(sname);
            if (ctx.direct_dns_primary.empty()) ctx.direct_dns_primary = sname;
            emit_dns_server_node(ctx, dns_servers_os, sname, *parsed, (android_protect && parsed->encrypted) ? "direct" : "", "bootstrap");
        }
        if (ctx.direct_dns_primary.empty()) {
            ctx.direct_dns_primary = "direct-dns-0";
            used_server_names.insert(ctx.direct_dns_primary);
            ctx.emitted_dns_server_tags.insert(ctx.direct_dns_primary);
            emit_dns_server_node(ctx, dns_servers_os, "direct-dns-0",
                                 ParsedDnsServer{.type = "udp", .host = "223.5.5.5", .port = 53, .is_ip = true}, "", "bootstrap");
        }

        std::string remote_detour = ctx.resolve_target_tag(sd.remote_detour_target.empty() ? kCanonicalProxyGroupId : std::string_view(sd.remote_detour_target));
        if (remote_detour.empty() || remote_detour == "block") {
            auto pt = ctx.resolve_target_tag(kCanonicalProxyGroupId);
            remote_detour = (!pt.empty() && pt != "block") ? pt : std::string("direct");
        }
        std::vector<std::string> remote_list = sd.remote_dns.empty() ? std::vector<std::string>{"https://1.1.1.1/dns-query"} : sd.remote_dns;
        int ridx = 0;
        for (auto const& raw : remote_list) {
            auto parsed = parse_dns_url(raw);
            if (!parsed) { ctx.warnings.push_back("skipped invalid remote_dns: " + raw); continue; }
            std::string sname = "remote-dns-" + std::to_string(ridx++);
            used_server_names.insert(sname);
            ctx.emitted_dns_server_tags.insert(sname);
            if (ctx.remote_dns_primary.empty()) ctx.remote_dns_primary = sname;
            emit_dns_server_node(ctx, dns_servers_os, sname, *parsed, remote_detour, "bootstrap");
        }
        if (ctx.remote_dns_primary.empty()) {
            ctx.remote_dns_primary = "remote-dns-0";
            used_server_names.insert(ctx.remote_dns_primary);
            ctx.emitted_dns_server_tags.insert(ctx.remote_dns_primary);
            emit_dns_server_node(ctx, dns_servers_os, "remote-dns-0",
                                 ParsedDnsServer{.type = "https", .host = "1.1.1.1", .port = 443, .path = "/dns-query", .is_ip = true, .encrypted = true},
                                 remote_detour, "bootstrap");
        }

        std::vector<std::pair<std::string, WorkspaceDnsServerEntry const*>> custom_active;
        for (std::size_t ci = 0; ci < sd.custom_servers.size(); ++ci) {
            auto const& cs = sd.custom_servers[ci];
            auto parsed = parse_dns_url(cs.address);
            if (!parsed) { ctx.warnings.push_back("skipped invalid custom DNS server: " + cs.address); continue; }
            std::string dt;
            if (!trim(cs.detour_target).empty()) {
                dt = ctx.resolve_target_tag(cs.detour_target);
                if (dt.empty() || dt == "block") {
                    ctx.warnings.push_back("skipped custom DNS server '" + cs.tag + "': unresolved detour_target '" + cs.detour_target + "'");
                    continue;
                }
            } else if (android_protect && parsed->encrypted) dt = "direct";
            std::string const base_tag = sanitize_tag(cs.tag.empty() ? ("custom-dns-" + std::to_string(ci)) : cs.tag, "custom-dns");
            std::string stag = base_tag;
            for (unsigned n = 2; !used_server_names.insert(stag).second; ++n) stag = base_tag + "-" + std::to_string(n);
            ctx.emitted_dns_server_tags.insert(stag);
            emit_dns_server_node(ctx, dns_servers_os, stag, *parsed, dt, "bootstrap");
            custom_active.emplace_back(std::move(stag), &cs);
        }

        std::optional<std::pair<std::string, std::uint16_t>> dns_listen_ep;
        std::string_view listen_raw = !ctx.host.dns_listen.empty() ? std::string_view(ctx.host.dns_listen)
            : (is_android ? std::string_view(ctx.host.android.dns_listen) : std::string_view{});
        if (!listen_raw.empty()) {
            if (auto hp = platform::split_host_port(listen_raw, true))
                if (platform::parse_ip_address(hp->host)) dns_listen_ep = {std::string(hp->host), hp->port};
        }
        std::string fakeip_line;
        if (sd.fake_ip_enabled) {
            if (ctx.host.state_dir.empty() || !is_host_absolute_path(ctx.host.state_dir)) {
                ctx.warnings.push_back("fake-ip disabled: absolute host.state_dir is required");
            } else {
                if (!dns_listen_ep) dns_listen_ep = {"127.0.0.1", 1053};
                auto v4 = coerce_fakeip_v4(sd.fake_ip_v4_pool, ctx.warnings);
                auto v6 = validate_fakeip_v6(sd.fake_ip_v6_pool, ctx.warnings);
                fakeip_line = "  fake-ip ipv4-pool=" + kdl_quote_v2(v4);
                if (!v6.empty()) fakeip_line += " ipv6-pool=" + kdl_quote_v2(v6);
                fakeip_line += " server=" + kdl_quote_v2(ctx.remote_dns_primary) + "\n";
                ctx.fake_ip_active = true;
            }
        }

        std::size_t dns_rule_count = 0;
        for (auto const& hr : host_rules) { dns_rules_os << "    - " << hr << " to=\"static-hosts\"\n"; ++dns_rule_count; }
        for (auto const& dom : ctx.protect_domains) { dns_rules_os << "    - domain=" << kdl_emit::Quoted(dom) << " to=" << kdl_emit::Quoted(ctx.direct_dns_primary) << '\n'; ++dns_rule_count; }
        if (sd.block_aaaa) { dns_rules_os << "    - query-type=\"AAAA\" action=\"reject\" rcode=\"NOERROR\"\n"; ++dns_rule_count; }
        if (sd.block_svcb_https) {
            dns_rules_os << "    - query-type=\"SVCB\" action=\"reject\" rcode=\"NOERROR\"\n"
                         << "    - query-type=\"HTTPS\" action=\"reject\" rcode=\"NOERROR\"\n";
            dns_rule_count += 2;
        }
        auto emit_dns_domain_and_rs = [&](std::vector<std::string> const& doms, std::vector<std::string> const& rsets, std::string const& tail) {
            for (auto const& d : doms) {
                if (auto atom = parse_domain_expr(d)) { dns_rules_os << "    - " << atom->kind << '=' << kdl_emit::Quoted(atom->value) << tail; ++dns_rule_count; }
            }
            for (auto const& rs : rsets) {
                auto it = ctx.asset_by_tag.find(rs);
                if (it == ctx.asset_by_tag.end()) continue;
                std::string why;
                if (!valid_ruleset_asset(ctx, *it->second, true, why)) {
                    if (lower_ascii(it->second->format) != "ipcidr-list") ctx.warnings.push_back("DNS rule skipped invalid rule-set '" + rs + "': " + why);
                    continue;
                }
                ref_dns_sets.insert(rs);
                dns_rules_os << "    - rule-set=" << kdl_emit::Quoted(rs) << tail;
                ++dns_rule_count;
            }
        };
        for (auto const& [stag, cs] : custom_active)
            emit_dns_domain_and_rs(cs->domains, cs->rule_sets, " to=" + kdl_quote_v2(stag) + "\n");
        for (auto const& r : scheme.rules) {
            if (!r.enabled || r.target_missing || r.invert || !r.predicate_groups.empty() || !r.or_branches.empty()) continue;
            auto sc = lower_ascii(r.scope);
            if (sc != "both" && sc != "dns_only") continue;
            auto tgt = ctx.resolve_target_tag(r.target);
            if (tgt.empty()) continue;
            auto tail = (tgt == "block") ? std::string(" action=\"reject\" rcode=\"NXDOMAIN\"\n")
                                         : (" to=" + kdl_quote_v2(tgt == "direct" ? ctx.direct_dns_primary : ctx.remote_dns_primary) + "\n");
            emit_dns_domain_and_rs(r.domains, r.rule_sets, tail);
        }

        dns_out << "dns {\n";
        if (dns_listen_ep) dns_out << "  listen host=" << kdl_emit::Quoted(dns_listen_ep->first) << " port=" << dns_listen_ep->second << '\n';
        dns_out << "  servers {\n" << dns_servers_os.view() << "  }\n";
        if (!fakeip_line.empty()) dns_out << fakeip_line;
        if (!ref_dns_sets.empty()) {
            dns_out << "  rulesets {\n";
            for (auto const& rs_tag : ref_dns_sets)
                if (auto it = ctx.asset_by_tag.find(rs_tag); it != ctx.asset_by_tag.end()) emit_ruleset_decl(ctx, dns_out, *it->second, true, dns_has_remote);
            dns_out << "  }\n";
        }
        if (dns_rule_count > 0) dns_out << "  rules {\n" << dns_rules_os.view() << "  }\n";
        dns_out.quoted_line("  final ", resolved_default_tag == "direct" ? ctx.direct_dns_primary : ctx.remote_dns_primary);
        dns_out.quoted_line("  strategy ", normalize_dns_strategy(sd.strategy));
        if (sd.serve_stale_seconds > 0) dns_out << "  optimistic-cache-seconds " << sd.serve_stale_seconds << '\n';
        dns_out << "}\n";
        ctx.dns_emitted = true;
        return {};
    }
}
