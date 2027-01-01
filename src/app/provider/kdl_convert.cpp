// Standalone convert-config KDL assembly (DNS, http-clients, outbounds, endpoints, groups, routing).
module provider;
import std;
import provider.kdl_escape;
import platform.ip_address;
import provider.secret_file;
import :detail;

namespace provider {
    using namespace detail;

    namespace {
        auto parse_listen_ep(std::string_view s) -> std::pair<std::string, std::uint16_t> {
            if (auto hp = split_host_port(s)) return *hp;
            return {"127.0.0.1", 7890};
        }

        auto system_ca_exists() -> bool {
            for (std::string_view p : {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"}) {
                std::error_code ec;
                if (std::filesystem::is_regular_file(p, ec) && !ec) return true;
            }
            return false;
        }

        auto is_supported_rs_fmt(std::string_view fmt) noexcept -> bool {
            return fmt == "kdl" || fmt == "beve" || fmt == "srs" || fmt == "nxmm" || fmt == "json" ||
                   fmt == "domain-list" || fmt == "ipcidr-list" || fmt == "classical" || fmt == "adguard";
        }

        auto emit_dns_and_http_clients(kdl_emit::Writer& out, ParsedDocument const& doc,
                                       std::set<std::string> const& valid_tags,
                                       std::unordered_map<std::string, std::string> const& name_to_tag,
                                       std::set<std::string> const& non_manual_groups,
                                       std::unordered_map<std::string, ProxyProtocol> const& ep_kinds,
                                       std::string_view fallback_ca,
                                       bool need_dns, bool any_remote_rs, bool allow_external_files,
                                       std::set<std::string>& dns_tags_out,
                                       std::set<std::string>& hc_tags_out,
                                       std::string& def_hc_out) -> std::expected<void, std::string> {
            auto resolve_tag = [&](std::string const& raw) -> std::string {
                if (raw.empty()) return {};
                if (auto it = name_to_tag.find(raw); it != name_to_tag.end() && valid_tags.contains(it->second))
                    return it->second;
                if (valid_tags.contains(raw)) return raw;
                return {};
            };
            std::vector<std::string> dns_lines;
            std::string first_dns;
            for (auto const& ds : doc.dns_servers) {
                if (ds.tag.empty() || dns_tags_out.contains(ds.tag)) continue;
                auto t = lower_ascii(ds.type);
                if (t == "local" || t == "dhcp" || t == "mdns") {
                    dns_lines.push_back("    server " + kdl_quote_v2(ds.tag) + " type=" + kdl_quote_v2(t) + "\n");
                    dns_tags_out.insert(ds.tag);
                    if (first_dns.empty()) first_dns = ds.tag;
                } else if (t == "mesh" || t == "tailscale" || t == "openvpn" || t == "openconnect") {
                    auto it = ep_kinds.find(ds.endpoint_tag);
                    bool match = it != ep_kinds.end() &&
                        ((t == "mesh" && it->second == ProxyProtocol::netbird) ||
                         (t == "tailscale" && it->second == ProxyProtocol::tailscale) ||
                         (t == "openvpn" && it->second == ProxyProtocol::openvpn_client) ||
                         (t == "openconnect" && it->second == ProxyProtocol::openconnect));
                    if (!match) {
                        if (t=="mesh") return provider_error("invalid NetBird DNS endpoint: ",ds.endpoint_tag);
                        continue;
                    }
                    kdl_emit::Writer l;
                    l << "    server " << kdl_emit::Quoted(ds.tag) << " type=" << kdl_emit::Quoted(t)
                      << " endpoint=" << kdl_emit::Quoted(ds.endpoint_tag);
                    if (ds.accept_default_resolvers) l << " accept-default-resolvers=#true";
                    if (ds.accept_search_domain) l << " accept-search-domain=#true";
                    l << '\n';
                    dns_lines.push_back(std::move(l).finish());
                    dns_tags_out.insert(ds.tag);
                    if (first_dns.empty()) first_dns = ds.tag;
                } else if (t == "udp" || t == "tcp" || t == "tls" || t == "https" || t == "quic" || t == "https3") {
                    if (ds.host.empty()) continue;
                    bool is_ip = platform::parse_ip_address(ds.host).has_value();
                    bool enc = (t == "tls" || t == "https" || t == "quic" || t == "https3");
                    std::string sni = !ds.server_name.empty() ? ds.server_name : (is_domain_hostname(ds.host) ? ds.host : std::string{});
                    if (enc && !is_domain_hostname(sni)) continue;
                    if (!is_ip && !is_domain_hostname(ds.host)) continue;
                    if (!is_ip && ds.domain_resolver.empty())
                        return provider_error("DNS server '", ds.tag, "' requires a domain_resolver for its hostname");
                    kdl_emit::Writer l;
                    l << "    server " << kdl_emit::Quoted(ds.tag) << " type=" << kdl_emit::Quoted(t) << " host=" << kdl_emit::Quoted(ds.host);
                    if (ds.port > 0) l << " port=" << ds.port;
                    if (enc) {
                        l << " server-name=" << kdl_emit::Quoted(sni);
                        if (!fallback_ca.empty()) l << " ca-file=" << kdl_emit::Quoted(fallback_ca);
                    }
                    if ((t == "https" || t == "https3") && !ds.path.empty()) l << " path=" << kdl_emit::Quoted(ds.path);
                    if (!is_ip) l << " domain-resolver=" << kdl_emit::Quoted(ds.domain_resolver);
                    auto dt = ds.detour_is_direct ? std::string("direct")
                                                  : resolve_tag(!ds.detour_raw.empty() ? ds.detour_raw : ds.detour);
                    if (!dt.empty() && dt != "block")
                        l << " detour=" << kdl_emit::Quoted(dt);
                    l << '\n';
                    dns_lines.push_back(std::move(l).finish());
                    dns_tags_out.insert(ds.tag);
                    if (first_dns.empty()) first_dns = ds.tag;
                }
            }
            if (dns_tags_out.size() != doc.dns_servers.size()) {
                auto missing = [&](std::string const& tag) { return !tag.empty() && !dns_tags_out.contains(tag); };
                for (auto const& ds : doc.dns_servers)
                    if (dns_tags_out.contains(ds.tag) && missing(ds.domain_resolver))
                        return provider_error("DNS server '", ds.tag, "' references a resolver that could not be converted");
                for (auto const& proxy : doc.proxies)
                    if (missing(proxy.domain_resolver))
                        return provider_error("outbound '", proxy.tag, "' references a resolver that could not be converted");
                for (auto const& rule : doc.rules)
                    if (missing(rule.resolve_server))
                        return provider_error("resolve action references a DNS server that could not be converted");
            }
            if (dns_lines.empty() && (need_dns || any_remote_rs || !doc.http_clients.empty())) {
                dns_lines.emplace_back("    server \"local\" type=\"local\"\n");
                dns_tags_out.insert("local");
                first_dns = "local";
            }
            if (!doc.default_domain_resolver.empty() && !dns_tags_out.contains(doc.default_domain_resolver))
                return provider_error("route.default_domain_resolver refers to a DNS server that could not be converted");
            if (!doc.dns_final.empty() && !dns_tags_out.contains(doc.dns_final))
                return provider_error("dns.final refers to a DNS server that could not be converted");
            if (!dns_lines.empty()) {
                out << "dns {\n  servers {\n";
                for (auto const& l : dns_lines) out << l;
                out << "  }\n";
                if (!doc.default_domain_resolver.empty())
                    out << "  default " << kdl_emit::Quoted(doc.default_domain_resolver) << '\n';
                out << "  final " << kdl_emit::Quoted(doc.dns_final.empty() ? first_dns : doc.dns_final) << "\n}\n";
            }
            if (dns_tags_out.empty()) return {};
            auto const& boot_dr = doc.default_domain_resolver.empty() ? first_dns : doc.default_domain_resolver;
            std::vector<ParsedHttpClient> clients;
            std::set<std::string> declared_hc_tags;
            for (auto const& hc : doc.http_clients) {
                if (hc.tag.empty() || declared_hc_tags.contains(hc.tag)) continue;
                declared_hc_tags.insert(hc.tag);
                hc_tags_out.insert(hc.tag);
                clients.push_back(hc);
            }
            // Validate ALL explicit http_client references strictly against declared clients BEFORE
            // generating any implicit default client for omitted references.
            if (!doc.default_http_client.empty() &&
                !declared_hc_tags.contains(doc.default_http_client))
                return provider_error("route.default_http_client references undefined http_client '", doc.default_http_client, "'");
            bool any_omitted_hc = false;
            if (any_remote_rs) {
                for (auto const& rs : doc.rule_sets) {
                    if (rs.source_type != "remote" || !rs.url.starts_with("https://") || !is_supported_rs_fmt(rs.format)) continue;
                    if (rs.has_http_client || !rs.http_client.empty()) {
                        if (!declared_hc_tags.contains(rs.http_client))
                            return std::unexpected("route.rule_set '" + rs.tag + "' references undefined http_client '" + rs.http_client + "'");
                    } else {
                        any_omitted_hc = true;
                    }
                }
            }
            if (!doc.default_http_client.empty()) {
                def_hc_out = doc.default_http_client;
            } else if (any_omitted_hc) {
                def_hc_out = declared_hc_tags.contains("ruleset-http")
                    ? std::string("ruleset-http-default") : std::string("ruleset-http");
                for (unsigned n = 2; declared_hc_tags.contains(def_hc_out); ++n)
                    def_hc_out = "ruleset-http-default-" + std::to_string(n);
                hc_tags_out.insert(def_hc_out);
                clients.push_back(ParsedHttpClient{.tag = def_hc_out, .detour = "direct", .domain_resolver = boot_dr});
            }
            if (!clients.empty()) {
                out << "http-clients {\n";
                if (!def_hc_out.empty()) out.quoted_line("  default ", def_hc_out);
                for (auto const& hc : clients) {
                    std::string ob = "direct";
                    if (hc.detour_is_direct) {
                        ob = "direct";
                    } else if (!hc.detour_raw.empty() || !hc.detour.empty()) {
                        std::string resolved = resolve_tag(hc.detour_raw);
                        if (resolved.empty()) resolved = resolve_tag(hc.detour);
                        if (resolved.empty()) {
                            auto const& ref = !hc.detour_raw.empty() ? hc.detour_raw : hc.detour;
                            return std::unexpected("http-client '" + hc.tag + "' detour '" + ref +
                                                   "' cannot be resolved to an available outbound");
                        }
                        if (resolved == "block" || non_manual_groups.contains(resolved)) {
                            return std::unexpected("http-client '" + hc.tag + "' detour '" + resolved +
                                                   "' must be 'direct', a leaf outbound, or a manual selector group");
                        }
                        ob = std::move(resolved);
                    }
                    std::string dr = boot_dr;
                    if (!hc.domain_resolver.empty()) {
                        if (!dns_tags_out.contains(hc.domain_resolver))
                            return std::unexpected("http-client '" + hc.tag + "' domain_resolver '" +
                                                   hc.domain_resolver + "' is not a defined DNS server");
                        dr = hc.domain_resolver;
                    }
                    out << "  " << kdl_emit::Quoted(hc.tag) << " {\n    outbound " << kdl_emit::Quoted(ob)
                        << "\n    domain-resolver " << kdl_emit::Quoted(dr) << '\n';
                    std::string_view ca = fallback_ca;
                    if (!hc.ca_file.empty()) {
                        if (!allow_external_files)
                            return provider_error("http-client '", hc.tag, "' ca-file is not allowed in untrusted subscription");
                        if (!is_host_absolute_path(hc.ca_file))
                            return std::unexpected("http-client '" + hc.tag + "' ca-file must be absolute: " + hc.ca_file);
                        ca = hc.ca_file;
                    }
                    if (!ca.empty()) out.quoted_line("    ca-file ", ca);
                    out << "  }\n";
                }
                out << "}\n";
            }
            return {};
        }
    }

    auto parse_subscription(std::string_view body, ProviderFormat fmt, bool allow_external_files)
        -> std::expected<ParsedDocument, std::string> {
        if (body.size() >= 3 && body.substr(0, 3) == "\xef\xbb\xbf") body.remove_prefix(3);
        std::string_view raw_body = body;
        if (fmt == ProviderFormat::singbox_json || fmt == ProviderFormat::sip008_json) {
            if (raw_body.empty()) return provider_error("empty subscription input");
            return detail::parse_singbox_or_sip008(raw_body, fmt, allow_external_files);
        }
        auto trimmed = detail::trim(raw_body);
        if (trimmed.empty()) return provider_error("empty subscription input");
        if (fmt == ProviderFormat::ovpn) return detail::parse_ovpn_document(trimmed, allow_external_files);
        if (fmt == ProviderFormat::uri_list) return detail::parse_uri_list(raw_body, false);
        if (fmt == ProviderFormat::clash_yaml) return detail::parse_clash_yaml(trimmed, allow_external_files);
        if (fmt == ProviderFormat::base64_uri) {
            auto dec = detail::base64_decode(trimmed);
            if (!dec) return provider_error("invalid base64 subscription payload");
            return detail::parse_uri_list(*dec, true);
        }
        // Pass raw_body (after optional BOM strip only) so JSON parser alone enforces RFC 8259 whitespace.
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            return detail::parse_singbox_or_sip008(raw_body, ProviderFormat::auto_detect, allow_external_files);
        auto looks_clash_yaml = [](std::string_view sv) {
            return sv.starts_with("proxies:") || sv.starts_with("proxy-groups:") || sv.starts_with("mixed-port:") ||
                   sv.contains("\nproxies:") || sv.contains("\nproxy-groups:");
        };
        if (looks_clash_yaml(trimmed)) return detail::parse_clash_yaml(trimmed, allow_external_files);
        if (detail::looks_like_ovpn(trimmed)) return detail::parse_ovpn_document(trimmed, allow_external_files);
        if (trimmed.contains("://")) return detail::parse_uri_list(raw_body, false);
        if (auto dec = detail::base64_decode(trimmed)) {
            std::string_view dec_raw = *dec;
            if (dec_raw.size() >= 3 && dec_raw.substr(0, 3) == "\xef\xbb\xbf") dec_raw.remove_prefix(3);
            auto dec_sv = detail::trim(dec_raw);
            if (dec_sv.starts_with('{') || dec_sv.starts_with('['))
                return detail::parse_singbox_or_sip008(dec_raw, ProviderFormat::auto_detect, allow_external_files);
            if (looks_clash_yaml(dec_sv)) return detail::parse_clash_yaml(dec_sv, allow_external_files);
            if (detail::looks_like_ovpn(dec_sv)) return detail::parse_ovpn_document(dec_sv, allow_external_files);
            if (dec_sv.contains("://")) return detail::parse_uri_list(dec_raw, true);
        }
        return provider_error("unrecognized subscription or configuration format");
    }

    auto convert_config_to_kdl(std::string_view input, ConvertOptions const& opts)
        -> std::expected<std::pair<std::string, std::vector<std::string>>, std::string> {
        auto parsed = parse_subscription(input, opts.format, opts.allow_external_files);
        if (!parsed) return std::unexpected(parsed.error());
        auto doc = std::move(*parsed);
        if (auto ok = apply_document_filter(doc, opts.filter); !ok) return std::unexpected(ok.error());
        if (doc.detected_format == ProviderFormat::singbox_json && doc.default_outbound.empty())
            return provider_error("cannot convert the first outbound selected by the implicit sing-box default");
        if (doc.proxies.empty() && doc.groups.empty() && !doc.builtin_outbounds_only)
            return provider_error("no matching proxies after filtering");

        std::set<std::string> used_secrets;
        std::string fallback_ca = !opts.ca_file.empty() ? opts.ca_file : opts.filter.ca_file;
        std::vector<std::pair<std::string, std::string>> emitted;
        std::set<std::string> valid_tags{"direct", "block"};
        std::unordered_map<std::string, std::string> name_to_tag;
        for (auto const& alias : doc.direct_aliases) name_to_tag.try_emplace(alias, "direct");
        std::unordered_map<std::string, ProxyProtocol> ep_kinds;
        bool any_insecure = false, any_ech_dns = false;
        for (auto const& p : doc.proxies) {
            if (p.skip_cert_verify) any_insecure = true;
            if (p.ech_dns) any_ech_dns = true;
            std::string_view dr;
            if (!p.domain_resolver.empty() &&
                (p.protocol==ProxyProtocol::tailscale || p.protocol==ProxyProtocol::netbird || is_domain_hostname(p.host)))
                dr = p.domain_resolver;
            std::set<std::string> pending_secrets;
            std::vector<StagedSecret> staged_secrets;
            DetailSecretWriter writer = [&](std::string_view hint, std::string_view content) -> std::expected<std::string, std::string> {
                return stage_provider_secret(opts, used_secrets, pending_secrets, staged_secrets, hint, content);
            };
            auto kdl = emit_outbound_kdl_with_resolver(p, writer, fallback_ca, dr);
            if (!kdl) {
                if (p.protocol==ProxyProtocol::netbird) return std::unexpected(kdl.error());
                doc.warnings.push_back(kdl.error());
                continue;
            }
            if (auto committed = commit_provider_secrets(opts, used_secrets, staged_secrets); !committed) {
                doc.warnings.push_back(committed.error()); continue;
            }
            valid_tags.insert(p.tag);
            if (is_endpoint_protocol(p.protocol)) ep_kinds.emplace(p.tag, p.protocol);
            if (!p.display_name.empty()) name_to_tag.try_emplace(p.display_name, p.tag);
            name_to_tag.try_emplace(p.tag, p.tag);
            emitted.emplace_back(p.tag, std::move(*kdl));
        }
        for (auto const& view : doc.tailscale_exits) {
            auto parent = ep_kinds.find(view.endpoint_tag);
            if (parent == ep_kinds.end() || parent->second != ProxyProtocol::tailscale)
                return provider_error("missing Tailscale endpoint for ", view.display_name);
            if (!valid_tags.insert(view.tag).second || !name_to_tag.emplace(view.display_name, view.tag).second ||
                !name_to_tag.emplace(view.tag, view.tag).second)
                return provider_error("ambiguous Tailscale exit tag: ", view.tag);
            emitted.emplace_back(view.tag, "  reference " + kdl_quote_v2(view.tag) +
                " endpoint=" + kdl_quote_v2(view.endpoint_tag) + " exit-node=" + kdl_quote_v2(view.exit_node) + "\n");
        }
        if (!doc.proxies.empty() && emitted.empty()) {
            std::string reason = doc.warnings.empty() ? "no valid proxies could be emitted" : doc.warnings.back();
            return provider_error("failed to import any valid proxy: ", reason);
        }
        if (any_insecure)
            doc.warnings.push_back("upstream skip-cert-verify/insecure was upgraded to verified TLS (specify --ca-file or trust system CAs)");

        kdl_emit::Writer out;
        if (!fallback_ca.empty()) out << "certificate {\n  ca-file " << kdl_emit::Quoted(fallback_ca) << "\n}\n";
        else if (system_ca_exists()) out << "certificate {\n  store \"system\"\n}\n";

        auto [in_host, in_port] = parse_listen_ep(opts.inbound_listen);
        if (doc.inbound_port && opts.inbound_listen == "127.0.0.1:7890") in_port = doc.inbound_port;
        auto in_type = opts.inbound_type.empty() ? doc.inbound_type : opts.inbound_type;
        if (in_type != "socks5" && in_type != "http") in_type = "mixed";
        auto in_tag = doc.inbound_tag.empty() ? std::string("local-in") : doc.inbound_tag;
        out << "inbounds {\n  inbound " << kdl_emit::Quoted(in_tag) << " type=" << kdl_emit::Quoted(in_type) << " {\n    listen host="
            << kdl_emit::Quoted(in_host) << " port=" << in_port << "\n    authentication \"none\"\n  }\n}\n";

        out << "outbounds {\n  direct \"direct\"\n  block \"block\"\n";
        std::vector<std::string> emitted_eps;
        for (auto const& [tag, node_kdl] : emitted) {
            if (node_kdl.starts_with("  endpoint ")) emitted_eps.push_back(node_kdl);
            else out << node_kdl;
        }

        struct ResolvedGroup { ParsedGroup const* group = nullptr; std::vector<std::string> members; bool alive = true; };
        std::vector<ResolvedGroup> group_candidates;
        std::set<std::string> declared_groups;
        for (auto const& g : doc.groups) {
            if (g.name.empty() || valid_tags.contains(g.name) || !declared_groups.insert(g.name).second) continue;
            group_candidates.push_back({&g, {}, true});
            if (!g.display_name.empty()) name_to_tag.try_emplace(g.display_name, g.name);
            name_to_tag.try_emplace(g.name, g.name);
        }
        auto resolve_member = [&](std::string const& m) -> std::string {
            if (m == "direct" || m == "block") return m;
            if (auto it = name_to_tag.find(m); it != name_to_tag.end() &&
                (valid_tags.contains(it->second) || declared_groups.contains(it->second))) return it->second;
            if (valid_tags.contains(m) || declared_groups.contains(m)) return m;
            return {};
        };
        for (;;) {
            bool changed = false;
            for (auto& rg : group_candidates) {
                if (!rg.alive) continue;
                auto const& g = *rg.group;
                rg.members.clear();
                for (auto const& raw_m : g.members) {
                    auto m = resolve_member(raw_m);
                    if (m.empty() || m == g.name) continue;
                    if (!std::ranges::contains(rg.members, m)) rg.members.push_back(std::move(m));
                }
                if (rg.members.empty() && g.use_providers.empty() && !g.has_filter)
                    for (auto const& [t, _] : emitted) rg.members.push_back(t);
                if (rg.members.empty() && g.use_providers.empty()) {
                    rg.alive = false; declared_groups.erase(g.name); changed = true;
                }
            }
            if (!changed) break;
        }

        std::vector<std::string> group_kdl;
        std::set<std::string> group_names, non_manual_groups, referenced_outbounds;
        for (auto const& rg : group_candidates) {
            if (!rg.alive) continue;
            auto const& g = *rg.group;
            for (auto const& m : rg.members) referenced_outbounds.insert(m);
            group_names.insert(g.name);
            if (g.type != "selector") non_manual_groups.insert(g.name);
            valid_tags.insert(g.name);
            kdl_emit::Writer go;
            go << "  outbound " << kdl_emit::Quoted(g.name) << " type=" << kdl_emit::Quoted(g.type) << " {\n";
            if (!g.display_name.empty()) go.quoted_line("    display-name ", g.display_name);
            if (!rg.members.empty()) {
                go << "    members";
                for (auto const& m : rg.members) go << ' ' << kdl_emit::Quoted(m);
                go << '\n';
            }
            if (g.type == "selector" && !g.selected.empty()) {
                auto selected = resolve_member(g.selected);
                if (!std::ranges::contains(rg.members, selected))
                    return provider_error("missing selected member on ", g.name);
                go.quoted_line("    selected ", selected);
            }
            for (auto const& u : g.use_providers) go.quoted_line("    use ", u);
            if (g.type == "url-test" || g.type == "fallback" || g.type == "load-balance") {
                if (!g.probe_url.empty()) go.quoted_line("    probe-url ", g.probe_url);
                go << "    probe-interval-ms " << g.interval_ms << '\n';
                if (g.has_timeout) go << "    probe-timeout-ms " << g.timeout_ms << '\n';
                if (!g.expected_status.empty()) go.quoted_line("    probe-expected-status ", g.expected_status);
                if (g.type == "url-test") go << "    tolerance-ms " << g.tolerance_ms << '\n';
            }
            go << "  }\n";
            group_kdl.push_back(std::move(go).finish());
        }
        bool need_fallback_group = !emitted.empty() && (group_names.empty() || !opts.default_group.empty() ||
            std::ranges::any_of(emitted, [&](auto const& e) { return !referenced_outbounds.contains(e.first); }));
        std::string def_group = !opts.default_group.empty() ? sanitize_tag(opts.default_group, "proxy") : "proxy";
        if (need_fallback_group && !group_names.contains(def_group)) {
            kdl_emit::Writer go;
            go << "  outbound " << kdl_emit::Quoted(def_group) << " type=\"selector\" {\n    members";
            for (auto const& [t, _] : emitted) go << ' ' << kdl_emit::Quoted(t);
            go << "\n  }\n";
            group_kdl.push_back(std::move(go).finish());
            group_names.insert(def_group);
            valid_tags.insert(def_group);
        }
        for (auto const& gk : group_kdl) out << gk;
        out << "}\n";
        if (!emitted_eps.empty()) {
            out << "endpoints {\n";
            for (auto const& ek : emitted_eps) out << ek;
            out << "}\n";
        }

        bool has_provider_groups = std::ranges::any_of(group_candidates, [](auto const& rg) {
            return rg.alive && !rg.group->use_providers.empty();
        });
        if (emitted.empty() && !has_provider_groups && !doc.builtin_outbounds_only) {
            std::string reason = doc.warnings.empty() ? "no valid proxies could be emitted" : doc.warnings.back();
            return provider_error("failed to import any valid proxy: ", reason);
        }
        std::string resolved_default;
        if (doc.default_outbound_is_direct) {
            resolved_default = "direct";
        } else if (doc.default_outbound_is_block) {
            resolved_default = "block";
        } else {
            if (!doc.default_outbound_raw.empty()) {
                if (auto it = name_to_tag.find(doc.default_outbound_raw); it != name_to_tag.end() && valid_tags.contains(it->second))
                    resolved_default = it->second;
            }
            if (resolved_default.empty()) resolved_default = doc.default_outbound;
            if (!resolved_default.empty() && !valid_tags.contains(resolved_default)) {
                if (auto it = name_to_tag.find(resolved_default); it != name_to_tag.end() && valid_tags.contains(it->second))
                    resolved_default = it->second;
            }
        }
        if (!resolved_default.empty() && resolved_default != "direct" &&
            resolved_default != "block" && !valid_tags.contains(resolved_default)) {
            std::string reason = doc.warnings.empty() ? "outbound was not emitted" : doc.warnings.back();
            return std::unexpected("default outbound '" + doc.default_outbound + "' is unavailable: " + reason);
        }

        bool any_remote_rs = std::ranges::any_of(doc.rule_sets, [](auto const& rs) {
            return rs.source_type == "remote" && rs.url.starts_with("https://") && is_supported_rs_fmt(rs.format);
        });
        std::set<std::string> dns_server_tags, http_client_tags;
        std::string default_http_client;
        if (auto ok = emit_dns_and_http_clients(out, doc, valid_tags, name_to_tag, non_manual_groups, ep_kinds,
                                                fallback_ca, any_ech_dns, any_remote_rs,
                                                opts.allow_external_files, dns_server_tags, http_client_tags, default_http_client); !ok)
            return std::unexpected(ok.error());

        bool def_block = (resolved_default == "block");
        std::string def_out = def_block ? std::string("direct") :
            (valid_tags.contains(resolved_default) ? resolved_default :
             (group_names.contains(def_group) ? def_group : (emitted.empty() ? "direct" : emitted.front().first)));
        emit_converted_routing_kdl(out, doc, valid_tags, name_to_tag, dns_server_tags,
                                   http_client_tags, default_http_client, def_out, def_block, opts.allow_external_files);
        return std::pair{std::move(out).finish(), std::move(doc.warnings)};
    }
}
