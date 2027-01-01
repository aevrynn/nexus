// Stage 4b: Routing Schemes v2 emission (preserving conjunctive predicate groups, fail-closed quarantine)
// & stable http-clients across schemes (honoring per-client ca_file & domain_resolver).
module provider.workspace_compose;
import std;
import provider.kdl_escape;
import rules;
import platform.ip_address;
import provider.secret_file;
import :detail;

namespace provider::ws_detail {
    namespace {
        auto emit_or_group(kdl_emit::Writer& os, std::vector<std::string> const& lines, std::string_view ind = "      ") -> void {
            if (lines.empty()) return;
            if (lines.size() == 1) { os << ind << lines.front() << '\n'; return; }
            os << ind << "or {\n";
            for (auto const& l : lines) os << ind << "  " << l << '\n';
            os << ind << "}\n";
        }

        auto any_inbound_udp_capable(HostConfig const& h) -> bool {
            return std::ranges::any_of(h.inbounds, [](auto const& in) {
                auto t = lower_ascii(in.type);
                return in.enabled && (t == "tun" || t == "mixed" || t == "socks5");
            });
        }

        // Only adjust the unmodified Android LAN preset. A user's direct rules
        // and the rest of fc00::/7 must keep their original order and meaning.
        auto default_android_lan(WorkspaceRoutingScheme const& scheme, WorkspaceRoutingRule const& rule) -> bool {
            constexpr std::array<std::string_view, 6> ips{
                "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7"};
            return scheme.id == "rs_default" && scheme.source_subscription_id.empty() &&
                rule.id == "private-lan" && rule.locked && rule.scope == "both" && rule.target == "direct" &&
                !rule.invert && !rule.tls_fragment && rule.domains.empty() && rule.rule_sets.empty() &&
                rule.source_ips.empty() && rule.ports.empty() && rule.source_ports.empty() &&
                rule.networks.empty() && rule.protocols.empty() && rule.android_packages.empty() &&
                rule.desktop_process.empty() && rule.or_branches.empty() && rule.predicate_groups.empty() &&
                std::ranges::equal(rule.ips, ips);
        }

        auto format_ip_atom(std::string_view raw_ip, std::string_view cidr_kw, std::string_view priv_kw)
            -> std::optional<std::string> {
            auto t = lower_ascii(trim(raw_ip));
            if (t.empty()) return std::nullopt;
            if (t == "private" || t == "geoip:private") return std::string(priv_kw) + " #true";
            if (t.contains('/')) return std::string(cidr_kw) + " " + kdl_quote_v2(t);
            if (auto parsed = platform::parse_ip_address(t))
                return std::string(cidr_kw) + " " + kdl_quote_v2(t + (parsed->size == 4 ? "/32" : "/128"));
            return std::nullopt;
        }

        auto format_port_atom(std::string_view raw_p, std::string_view port_kw, std::string_view range_kw)
            -> std::optional<std::string> {
            auto t = trim(raw_p);
            if (t.empty()) return std::nullopt;
            if (t.contains('-') || t.contains(':')) {
                std::string rng(t);
                std::ranges::replace(rng, ':', '-');
                return std::string(range_kw) + " " + kdl_quote_v2(rng);
            }
            unsigned pv = 0;
            auto [e, ec] = std::from_chars(t.data(), t.data() + t.size(), pv);
            if (ec == std::errc{} && e == t.data() + t.size() && pv >= 1 && pv <= 65535)
                return std::string(port_kw) + " " + std::to_string(pv);
            return std::nullopt;
        }

        struct BuiltBranch {
            bool invert = false;
            std::vector<std::vector<std::string>> groups;
        };

        struct RuleBuildResult {
            std::vector<std::vector<std::string>> groups;
            std::vector<BuiltBranch> branches;
            std::set<std::string> rule_rsets;
            bool needs_ip_resolve = false;
            std::string error;
        };

        auto build_structured_atom(
            ComposeContext const& ctx, bool is_desktop, bool is_android,
            std::string_view k, std::string_view raw_v,
            std::vector<std::string>& atoms, std::set<std::string>& rule_rsets,
            bool& needs_ip_resolve, std::string& err) -> bool {
            auto v = trim(raw_v);
            if (v.empty()) { err = "empty value in predicate '" + std::string(k) + "'"; return false; }
            if (k == "domain" || k == "domain-suffix" || k == "domain-keyword" || k == "domain-regex" || k == "domain-wildcard") {
                std::string expr = (k == "domain") ? ("full:" + std::string(v))
                                 : (k == "domain-suffix" ? ("domain:" + std::string(v))
                                 : (k == "domain-keyword" ? ("keyword:" + std::string(v))
                                 : (k == "domain-regex" ? ("regexp:" + std::string(v)) : std::string(v))));
                auto a = parse_domain_expr(expr);
                if (!a) { err = "invalid domain predicate '" + std::string(v) + "'"; return false; }
                atoms.push_back(a->kind + " " + kdl_quote_v2(a->value));
            } else if (k == "ip-cidr" || k == "ip-is-private") {
                auto atom = (k == "ip-is-private") ? std::optional<std::string>("ip-is-private #true")
                                                   : format_ip_atom(v, "ip-cidr", "ip-is-private");
                if (!atom) { err = "invalid IP predicate '" + std::string(v) + "'"; return false; }
                atoms.push_back(std::move(*atom));
                needs_ip_resolve = true;
            } else if (k == "source-ip-cidr" || k == "source-ip-is-private") {
                auto atom = (k == "source-ip-is-private") ? std::optional<std::string>("source-ip-is-private #true")
                                                          : format_ip_atom(v, "source-ip-cidr", "source-ip-is-private");
                if (!atom) { err = "invalid source IP predicate '" + std::string(v) + "'"; return false; }
                atoms.push_back(std::move(*atom));
            } else if (k == "rule-set") {
                auto it = ctx.asset_by_tag.find(std::string(v));
                std::string why;
                if (it == ctx.asset_by_tag.end()) { err = "unknown rule-set '" + std::string(v) + "'"; return false; }
                if (!valid_ruleset_asset(ctx, *it->second, false, why)) { err = "invalid rule-set '" + std::string(v) + "': " + why; return false; }
                rule_rsets.insert(std::string(v));
                atoms.push_back("rule-set " + kdl_quote_v2(v));
                needs_ip_resolve = true;
            } else if (k == "port" || k == "port-range") {
                auto atom = format_port_atom(v, "port", "port-range");
                if (!atom) { err = "invalid port predicate '" + std::string(v) + "'"; return false; }
                atoms.push_back(std::move(*atom));
            } else if (k == "source-port" || k == "source-port-range") {
                auto atom = format_port_atom(v, "source-port", "source-port-range");
                if (!atom) { err = "invalid source-port predicate '" + std::string(v) + "'"; return false; }
                atoms.push_back(std::move(*atom));
            } else if (k == "network") {
                auto ln = lower_ascii(v);
                if (ln != "tcp" && ln != "udp") { err = "invalid network predicate '" + std::string(v) + "'"; return false; }
                atoms.push_back("network " + kdl_quote_v2(ln));
            } else if (k == "protocol") {
                auto lp = lower_ascii(v);
                if (!rules::parse_protocol(lp)) { err = "invalid protocol predicate '" + std::string(v) + "'"; return false; }
                atoms.push_back("protocol " + kdl_quote_v2(lp));
            } else if (k == "process-name" || k == "process-path") {
                if (!is_desktop) { err = "desktop process predicate unavailable on platform '" + ctx.host.platform + "'"; return false; }
                atoms.push_back(std::string(k) + " " + kdl_quote_v2(v));
            } else if (k == "package-name") {
                if (!is_android) { err = "android package predicate unavailable on platform '" + ctx.host.platform + "'"; return false; }
                atoms.push_back("package-name " + kdl_quote_v2(v));
            } else {
                err = "unsupported routing predicate '" + std::string(k) + "'";
                return false;
            }
            return true;
        }

        auto build_structured_group(
            ComposeContext const& ctx, bool is_desktop, bool is_android,
            WorkspaceRulePredicateGroup const& pg,
            std::vector<std::string>& atoms, std::set<std::string>& rule_rsets,
            bool& needs_ip_resolve, std::string& err) -> bool {
            if (!pg.atoms.empty()) {
                for (auto const& a : pg.atoms)
                    if (!build_structured_atom(ctx, is_desktop, is_android, a.kind, a.value, atoms, rule_rsets, needs_ip_resolve, err))
                        return false;
                return !atoms.empty();
            }
            if (pg.values.empty()) { err = "empty predicate group '" + pg.kind + "'"; return false; }
            for (auto const& raw_v : pg.values)
                if (!build_structured_atom(ctx, is_desktop, is_android, pg.kind, raw_v, atoms, rule_rsets, needs_ip_resolve, err))
                    return false;
            return !atoms.empty();
        }

        auto build_rule_predicates(ComposeContext const& ctx, WorkspaceRoutingRule const& r,
                                   bool is_desktop, bool is_android) -> RuleBuildResult {
            RuleBuildResult out{};
            if (!r.or_branches.empty()) {
                out.branches.reserve(r.or_branches.size());
                for (auto const& br : r.or_branches) {
                    if (br.predicate_groups.empty()) { out.error = "empty logical 'or' branch"; return out; }
                    BuiltBranch bb{.invert = br.invert};
                    for (auto const& pg : br.predicate_groups) {
                        std::vector<std::string> atoms;
                        if (!build_structured_group(ctx, is_desktop, is_android, pg, atoms,
                                                    out.rule_rsets, out.needs_ip_resolve, out.error))
                            return out;
                        bb.groups.push_back(std::move(atoms));
                    }
                    out.branches.push_back(std::move(bb));
                }
                return out;
            }
            if (!r.predicate_groups.empty()) {
                for (auto const& pg : r.predicate_groups) {
                    std::vector<std::string> atoms;
                    if (!build_structured_group(ctx, is_desktop, is_android, pg, atoms,
                                                out.rule_rsets, out.needs_ip_resolve, out.error))
                        return out;
                    out.groups.push_back(std::move(atoms));
                }
                return out;
            }
            auto push_grp = [&](std::vector<std::string>&& g) { if (!g.empty()) out.groups.push_back(std::move(g)); };
            auto build_flat = [&](std::string_view k, std::vector<std::string> const& vals) -> bool {
                if (vals.empty()) return true;
                std::vector<std::string> g;
                for (auto const& v : vals)
                    if (!build_structured_atom(ctx, is_desktop, is_android, k, v, g, out.rule_rsets, out.needs_ip_resolve, out.error))
                        return false;
                push_grp(std::move(g));
                return true;
            };
            if (!build_flat("domain-wildcard", r.domains) || !build_flat("ip-cidr", r.ips) ||
                !build_flat("source-ip-cidr", r.source_ips) || !build_flat("rule-set", r.rule_sets) ||
                !build_flat("port", r.ports) || !build_flat("source-port", r.source_ports) ||
                !build_flat("network", r.networks) || !build_flat("protocol", r.protocols) ||
                !build_flat("package-name", r.android_packages))
                return out;
            if (!r.desktop_process.empty()) {
                if (!is_desktop) { out.error = "desktop_process predicate unavailable on platform '" + ctx.host.platform + "'"; return out; }
                std::vector<std::string> g;
                for (auto const& proc : r.desktop_process) {
                    auto tp = trim(proc);
                    if (tp.empty()) { out.error = "empty desktop_process entry"; return out; }
                    g.push_back((is_host_absolute_path(tp) ? "process-path " : "process-name ") + kdl_quote_v2(tp));
                }
                push_grp(std::move(g));
            }
            return out;
        }

        struct ResolvedHttpClient {
            std::string tag;
            std::string outbound;
            std::string domain_resolver;
            std::string ca_file;
        };
    }

    auto emit_routing_and_dns(ComposeContext& ctx, WorkspaceRoutingScheme const& scheme,
                              kdl_emit::Writer& routing_out, kdl_emit::Writer& dns_out,
                              kdl_emit::Writer& http_clients_out) -> std::expected<void, std::string> {
        bool is_desktop = ctx.host.platform.starts_with("desktop-");
        bool is_android = (ctx.host.platform == "android");

        // 1. Resolve scheme.default_target (never silently leak missing target to direct!)
        auto norm_def = normalize_target_ref(scheme.default_target);
        bool def_block = false;
        std::string resolved_default;
        if (norm_def == "direct") {
            resolved_default = "direct";
        } else if (norm_def == "block") {
            resolved_default = "direct";
            def_block = true;
            ctx.warnings.push_back("routing default_target=block compiled via catch-all reject rule");
        } else if (auto t = ctx.resolve_target_tag(norm_def); !t.empty() && t != "block") {
            resolved_default = std::move(t);
        } else if (auto pt = ctx.resolve_target_tag(kCanonicalProxyGroupId); !pt.empty() && pt != "block") {
            resolved_default = std::move(pt);
            ctx.add_diagnostic("default_target_fallback", scheme.id,
                "routing scheme '" + scheme.id + "' default_target '" + scheme.default_target + "' unavailable; fell back to grp_proxy");
        } else {
            resolved_default = "direct";
            def_block = true;
            ctx.add_diagnostic("default_target_fallback", scheme.id,
                "routing scheme '" + scheme.id + "' default_target '" + scheme.default_target + "' unavailable and grp_proxy empty; fell back to block");
        }

        if (auto ok = prepare_workspace_http_client_tags(ctx); !ok) return ok;

        // 2. Emit DNS first so fake_ip_active, direct_dns_primary & emitted_dns_server_tags are known
        bool dns_has_remote = false, route_has_remote = false;
        if (auto ok = emit_dns_block(ctx, scheme, resolved_default, dns_out, dns_has_remote); !ok) return ok;

        // 3. Wire route-mode global to active scheme's default_target (or grp_proxy if default is direct/block)
        std::string global_target;
        if (!def_block && resolved_default != "direct") global_target = resolved_default;
        else if (auto pt = ctx.resolve_target_tag(kCanonicalProxyGroupId); !pt.empty() && pt != "block") global_target = std::move(pt);
        else if (!ctx.emitted_outbound_tags.empty()) global_target = ctx.emitted_outbound_tags.front();
        else global_target = "direct";

        std::set<std::string> ref_route_sets;
        kdl_emit::Writer rules_os;
        rules_os << "    - \"sniff\"\n";
        if (ctx.dns_emitted && any_inbound_udp_capable(ctx.host))
            rules_os << "    - action=\"hijack-dns\" {\n      or {\n        protocol \"dns\"\n        port 53\n      }\n    }\n";
        rules_os.quoted_line("    - \"route-mode\" \"direct\" to=\"direct\"\n    - \"route-mode\" \"global\" to=", global_target);
        auto ds = lower_ascii(scheme.domain_strategy);
        bool resolve_emitted = false;
        if (ctx.dns_emitted && ds == "ip-on-demand") { rules_os << "    - \"resolve\"\n"; resolve_emitted = true; }

        for (auto const& r : scheme.rules) {
            if (!r.enabled) continue;
            if (auto sc = lower_ascii(r.scope); sc != "both" && sc != "routing_only") continue;
            auto target_tag = r.target_missing ? std::string{} : ctx.resolve_target_tag(r.target);
            if (target_tag.empty()) {
                ctx.quarantined_rule_ids.push_back(r.id);
                ctx.add_diagnostic("rule_quarantined", r.id,
                    "routing rule '" + r.id + "' quarantined: target '" + r.target + "' missing or empty");
                continue;
            }
            auto built = build_rule_predicates(ctx, r, is_desktop, is_android);
            if (!built.error.empty()) {
                ctx.quarantined_rule_ids.push_back(r.id);
                ctx.add_diagnostic("rule_quarantined", r.id,
                    "routing rule '" + r.id + "' quarantined: " + built.error);
                continue;
            }
            if (built.groups.empty() && built.branches.empty()) continue;
            ref_route_sets.insert(built.rule_rsets.begin(), built.rule_rsets.end());

            if (ctx.dns_emitted && ds == "ip-if-non-match" && !resolve_emitted && built.needs_ip_resolve) {
                rules_os << "    - \"resolve\" route-only=#true\n";
                resolve_emitted = true;
            }
            rules_os << "    -";
            if (target_tag == "block") rules_os << " action=\"reject\"";
            else { rules_os << " to=" << kdl_emit::Quoted(target_tag); if (r.tls_fragment) rules_os << " tls-record-fragment=#true"; }
            rules_os << " {\n";
            auto emit_conj = [&](std::vector<std::vector<std::string>> const& gs, bool inv_c, std::string const& ind, bool wrap_and) {
                if (inv_c) {
                    rules_os << ind << "not {\n";
                    if (gs.size() > 1) {
                        rules_os << ind << "  and {\n";
                        for (auto const& grp : gs) emit_or_group(rules_os, grp, ind + "    ");
                        rules_os << ind << "  }\n";
                    } else emit_or_group(rules_os, gs.front(), ind + "  ");
                    rules_os << ind << "}\n";
                } else if (wrap_and && gs.size() > 1) {
                    rules_os << ind << "and {\n";
                    for (auto const& grp : gs) emit_or_group(rules_os, grp, ind + "  ");
                    rules_os << ind << "}\n";
                } else {
                    for (auto const& grp : gs) emit_or_group(rules_os, grp, ind);
                }
            };
            if (!built.branches.empty()) {
                std::string ind = "      ";
                if (r.invert) { rules_os << ind << "not {\n"; ind += "  "; }
                if (built.branches.size() > 1) {
                    rules_os << ind << "or {\n";
                    for (auto const& br : built.branches) emit_conj(br.groups, br.invert, ind + "  ", true);
                    rules_os << ind << "}\n";
                } else {
                    emit_conj(built.branches.front().groups, built.branches.front().invert, ind, r.invert);
                }
                if (r.invert) rules_os << "      }\n";
            } else {
                emit_conj(built.groups, r.invert, "      ", false);
            }
            if (ctx.android_tailscale_endpoint && default_android_lan(scheme, r))
                rules_os << "      not { ip-cidr \"fd7a:115c:a1e0::/48\" }\n";
            rules_os << "    }\n";
        }
        if (def_block) rules_os << "    - action=\"reject\"\n";

        routing_out << "routing {\n";
        if (ctx.eff_find_process) routing_out << "  find-process #true\n";
        if (!ref_route_sets.empty()) {
            routing_out << "  rulesets {\n";
            for (auto const& rs_tag : ref_route_sets)
                if (auto it = ctx.asset_by_tag.find(rs_tag); it != ctx.asset_by_tag.end()) emit_ruleset_decl(ctx, routing_out, *it->second, false, route_has_remote);
            routing_out << "  }\n";
        }
        routing_out << "  rules sniff-timeout-ms=300 unknown=\"skip\" udp=#true {\n" << rules_os.view() << "  }\n  final " << kdl_emit::Quoted(resolved_default) << "\n}\n";

        // Stable http-clients {} preserving per-client ca_file & domain_resolver and validating explicit references
        // strictly against exact declared client names BEFORE generating implicit default for omitted references.
        std::vector<ResolvedHttpClient> resolved_clients;
        std::unordered_set<std::string> configured_kdl_tags;
        for (auto const& hc : ctx.ws.http_clients) {
            auto tag = ctx.http_client_kdl_tag_by_raw.at(hc.tag);
            configured_kdl_tags.insert(tag);
            std::string ob = "direct";
            auto dt = trim(hc.detour_target);
            if (!dt.empty() && dt != "direct") {
                ob = ctx.resolve_target_tag(dt);
                if (ob.empty() || ob == "direct")
                    return std::unexpected("http-client '" + hc.tag + "' detour_target '" + hc.detour_target + "' cannot be resolved");
                if (ob == "block" || ctx.non_manual_group_tags.contains(ob))
                    return std::unexpected("http-client '" + hc.tag + "' detour_target '" + ob + "' must be 'direct', a leaf outbound, or a manual selector group");
            }
            std::string dr;
            if (!hc.domain_resolver.empty()) {
                if (!ctx.emitted_dns_server_tags.contains(hc.domain_resolver))
                    return std::unexpected("http-client '" + hc.tag + "' domain_resolver '" + hc.domain_resolver + "' is not a defined DNS server");
                dr = hc.domain_resolver;
            } else {
                dr = ctx.direct_dns_primary;
                if (dr.empty() || !ctx.dns_emitted)
                    return provider_error("http-client '", hc.tag, "' requires a DNS resolver");
            }
            std::string ca;
            if (!hc.ca_file.empty()) {
                if (!is_host_absolute_path(hc.ca_file))
                    return std::unexpected("http-client '" + hc.tag + "' ca_file must be an absolute path: " + hc.ca_file);
                ca = hc.ca_file;
            } else {
                ca = ctx.resolved_ca_file;
            }
            resolved_clients.push_back({std::move(tag), std::move(ob), std::move(dr), std::move(ca)});
        }

        // Pass 1: validate ALL explicit references strictly against exact raw declared http_client names.
        bool need_implicit_default = false;
        std::string default_hc;
        if (!ctx.ws.default_http_client.empty()) {
            auto it = ctx.http_client_kdl_tag_by_raw.find(ctx.ws.default_http_client);
            if (it == ctx.http_client_kdl_tag_by_raw.end())
                return provider_error("default_http_client references undefined http_client '", ctx.ws.default_http_client, "'");
            default_hc = it->second;
        }
        for (auto const& a : ctx.ws.rule_sets) {
            if (lower_ascii(a.source_type) != "remote" || !a.url.starts_with("https://")) continue;
            if (a.http_client.empty()) {
                if (ctx.ws.default_http_client.empty()) need_implicit_default = true;
            } else if (!ctx.http_client_kdl_tag_by_raw.contains(a.http_client)) {
                return std::unexpected("remote rule-set '" + a.tag + "' references undefined http_client '" + a.http_client + "'");
            }
        }

        // Pass 2: generate implicit default direct client ONLY when omitted references need one.
        if (need_implicit_default) {
            if (!ctx.dns_emitted || ctx.direct_dns_primary.empty())
                return provider_error("remote rule-set requires a DNS resolver for implicit http-client");
            std::string impl_tag = configured_kdl_tags.contains("ruleset-http")
                ? std::string("ruleset-http-default") : std::string("ruleset-http");
            for (unsigned n = 2; configured_kdl_tags.contains(impl_tag); ++n)
                impl_tag = "ruleset-http-default-" + std::to_string(n);
            resolved_clients.insert(resolved_clients.begin(),
                {impl_tag, "direct", ctx.direct_dns_primary, ctx.resolved_ca_file});
            default_hc = std::move(impl_tag);
        }
        if (default_hc.empty() && !resolved_clients.empty())
            default_hc = resolved_clients.front().tag;

        bool emit_http_clients = (ctx.any_workspace_remote_ruleset || route_has_remote || dns_has_remote || !resolved_clients.empty());
        if (emit_http_clients) {
            if (!ctx.dns_emitted)
                return provider_error("http-clients require an active DNS configuration");
            if (resolved_clients.empty()) {
                if (ctx.direct_dns_primary.empty())
                    return provider_error("remote rule-set requires a DNS resolver for implicit http-client");
                resolved_clients.push_back({"ruleset-http", "direct", ctx.direct_dns_primary, ctx.resolved_ca_file});
                default_hc = "ruleset-http";
            }
            http_clients_out << "http-clients {\n";
            if (!default_hc.empty()) http_clients_out.quoted_line("  default ", default_hc);
            for (auto const& hc : resolved_clients) {
                http_clients_out << "  " << kdl_emit::Quoted(hc.tag) << " {\n    outbound " << kdl_emit::Quoted(hc.outbound)
                                 << "\n    domain-resolver " << kdl_emit::Quoted(hc.domain_resolver) << '\n';
                if (!hc.ca_file.empty()) http_clients_out.quoted_line("    ca-file ", hc.ca_file);
                http_clients_out << "  }\n";
            }
            http_clients_out << "}\n";
        }
        return {};
    }
}
