// Workspace v2 loader, ParsedProxy -> WorkspaceNode converter & single-TX dangling-reference reconciliation.
module provider.workspace_compose;
import std;
import glaze;
import provider.node_convert;
import provider.types;
import rules.regex;
import :detail;

namespace provider::ws_detail {
    namespace {
        struct SchemaProbe { int schema_version = 0; };

        auto ensure_v2_tags(Workspace& ws) -> void {
            std::unordered_set<std::string> used{"direct", "block"};
            for (auto const& g : ws.groups) {
                if (g.id == kCanonicalProxyGroupId && !g.tag.empty()) used.insert(g.tag);
            }
            for (auto& ob : ws.outbounds) {
                if (ob.tag.empty() || !is_clean_tag(ob.tag) || ob.tag == "direct" || ob.tag == "block" ||
                    ob.tag == "proxy" || !used.insert(ob.tag).second) {
                    std::string base_id = ob.id.empty() ? ob.name : ob.id;
                    std::string cand = make_collision_free_tag("ob_", base_id);
                    for (unsigned n = 2; !used.insert(cand).second; ++n)
                        cand = make_collision_free_tag("ob_", base_id + "#" + std::to_string(n));
                    ob.tag = std::move(cand);
                }
            }
            for (auto& g : ws.groups) {
                if (g.id == kCanonicalProxyGroupId) {
                    g.tag = std::string(kCanonicalProxyGroupTag);
                    if (g.name.empty()) g.name = "Proxy";
                    used.insert(g.tag);
                    continue;
                }
                if (g.tag.empty() || !is_clean_tag(g.tag) || g.tag == "direct" || g.tag == "block" ||
                    g.tag == "proxy" || !used.insert(g.tag).second) {
                    std::string base_id = g.id.empty() ? g.name : g.id;
                    std::string cand = make_collision_free_tag("grp_", base_id);
                    for (unsigned n = 2; !used.insert(cand).second; ++n)
                        cand = make_collision_free_tag("grp_", base_id + "#" + std::to_string(n));
                    g.tag = std::move(cand);
                }
            }
        }
    }

    auto ensure_canonical_proxy_group(Workspace& ws) -> void {
        auto it = std::ranges::find(ws.groups, kCanonicalProxyGroupId, &WorkspaceGroup::id);
        if (it == ws.groups.end()) {
            WorkspaceGroup gp{};
            gp.id = std::string(kCanonicalProxyGroupId);
            gp.tag = std::string(kCanonicalProxyGroupTag);
            gp.name = "Proxy";
            gp.mode = "selector";
            gp.filters.push_back({.subscription_id = "*"});
            ws.groups.insert(ws.groups.begin(), std::move(gp));
        } else {
            it->tag = std::string(kCanonicalProxyGroupTag);
            if (it->name.empty()) it->name = "Proxy";
        }
    }

    auto encode_workspace(Workspace const& ws) -> glaze::WriteResult {
        return glaze::write_json(ws);
    }

    auto load_workspace_v2(std::string_view workspace_json) -> std::expected<Workspace, std::string> {
        if (workspace_json.size() > kMaxWorkspaceJsonBytes)
            return provider_error("workspace.json exceeds 8 MiB limit");
        SchemaProbe probe{};
        if (auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(probe, workspace_json))
            return std::unexpected("invalid workspace.json: " + format_json_error(
                static_cast<std::uint32_t>(err.ec), err.count, err.custom_error_message, workspace_json));
        if (probe.schema_version != 2)
            return std::unexpected(std::format(
                "unsupported workspace schema_version {} (only schema_version 2 is supported)", probe.schema_version));
        Workspace ws{};
        if (auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(ws, workspace_json))
            return std::unexpected("invalid workspace.json: " + format_json_error(
                static_cast<std::uint32_t>(err.ec), err.count, err.custom_error_message, workspace_json));
        ws.schema_version = 2;
        ensure_v2_tags(ws);
        if (ws.groups.empty() && !ws.outbounds.empty()) ensure_canonical_proxy_group(ws);
        if (ws.routing_schemes.empty()) {
            ws.routing_schemes.push_back({.id = "rs_default", .name = "Default", .default_target = std::string(kCanonicalProxyGroupId)});
        }
        if (ws.active_routing_scheme_id.empty() && !ws.routing_schemes.empty())
            ws.active_routing_scheme_id = ws.routing_schemes.front().id;
        return ws;
    }

    auto map_parsed_rule_to_v2(
        ParsedRule const& r, std::size_t idx, bool is_singbox,
        std::unordered_map<std::string, std::string> const& raw_to_ref)
        -> std::expected<WorkspaceRoutingRule, std::string> {
        std::string rid = "r_sub_" + std::to_string(idx + 1);
        if (!r.action.empty() && r.action != "route" && r.action != "reject" && r.action != "bypass")
            return std::unexpected("routing rule '" + rid + "': unsupported workspace action '" + r.action + "'");
        WorkspaceRoutingRule out{};
        out.id = rid;
        out.enabled = true;
        out.scope = "both";
        out.invert = r.invert;
        out.tls_fragment = r.tls_record_fragment;
        if (r.action == "reject" || r.target_is_block) {
            out.target = "block";
        } else if (r.target_is_direct || (r.action == "bypass" && r.target.empty() && r.target_raw.empty())) {
            out.target = "direct";
        } else {
            auto const& raw = !r.target_raw.empty() ? r.target_raw : r.target;
            std::string resolved;
            if (!r.target_raw.empty() && r.target_raw != "direct" && r.target_raw != "block") {
                if (auto it = raw_to_ref.find(r.target_raw); it != raw_to_ref.end()) resolved = it->second;
            }
            if (resolved.empty() && !r.target.empty() && r.target != "direct" && r.target != "block") {
                if (auto it = raw_to_ref.find(r.target); it != raw_to_ref.end()) resolved = it->second;
            }
            if (resolved.empty()) {
                if (is_singbox) {
                    if (raw == "direct" || raw == "block") resolved = raw;
                    else {
                        auto norm = normalize_target_ref(raw);
                        resolved = (norm == "direct" || norm == "block" || norm == kCanonicalProxyGroupId)
                            ? ("unresolved:" + raw) : raw;
                    }
                } else {
                    auto norm = normalize_target_ref(raw);
                    if (norm == "direct" || norm == "block") resolved = norm;
                    else if (auto it = raw_to_ref.find(norm); it != raw_to_ref.end()) resolved = it->second;
                    else resolved = norm;
                }
            }
            out.target = std::move(resolved);
        }

        auto bucket_for_kind = [](std::string_view k) noexcept -> int {
            if (k == "domain" || k == "domain-suffix" || k == "domain-keyword" || k == "domain-regex" || k == "domain-wildcard") return 1;
            if (k == "ip-cidr" || k == "ip-is-private") return 2;
            if (k == "source-ip-cidr" || k == "source-ip-is-private") return 3;
            if (k == "rule-set" || k == "geosite" || k == "geoip") return 4;
            if (k == "port" || k == "port-range") return 5;
            if (k == "source-port" || k == "source-port-range") return 6;
            if (k == "network") return 7;
            if (k == "protocol") return 8;
            if (k == "process-name" || k == "process-path") return 9;
            if (k == "package-name") return 10;
            return 0;
        };
        auto normalize_atom = [&](std::string_view k, std::string_view val, int& b_out)
            -> std::expected<WorkspaceRulePredicateAtom, std::string> {
            int b = bucket_for_kind(k);
            if (b == 0)
                return std::unexpected("routing rule '" + rid + "': unsupported workspace predicate '" + std::string(k) + "'");
            if (val.empty())
                return std::unexpected("routing rule '" + rid + "': empty value for predicate '" + std::string(k) + "'");
            if (k == "geoip" && lower_ascii(val) == "private") { b_out = 2; return WorkspaceRulePredicateAtom{"ip-is-private", "true"}; }
            if (k == "geoip") { b_out = 4; return WorkspaceRulePredicateAtom{"rule-set", "geoip-" + lower_ascii(val)}; }
            if (k == "geosite") { b_out = 4; return WorkspaceRulePredicateAtom{"rule-set", "geosite-" + lower_ascii(val)}; }
            b_out = b;
            if (k == "network" || k == "protocol") return WorkspaceRulePredicateAtom{std::string(k), lower_ascii(val)};
            return WorkspaceRulePredicateAtom{std::string(k), std::string(val)};
        };
        auto convert_preds = [&](std::vector<ParsedRulePredicate> const& src_preds,
                                 std::vector<WorkspaceRulePredicateGroup>& groups,
                                 std::array<std::size_t, 11>& bucket_counts) -> std::expected<void, std::string> {
            groups.reserve(src_preds.size());
            for (auto const& pred : src_preds) {
                WorkspaceRulePredicateGroup grp{};
                int grp_bucket = 0;
                bool multi_bucket = false;
                if (!pred.atoms.empty()) {
                    grp.kind = "or";
                    for (auto const& a : pred.atoms) {
                        int ab = 0;
                        auto na = normalize_atom(a.kind, a.value, ab);
                        if (!na) return std::unexpected(na.error());
                        if (grp_bucket == 0) grp_bucket = ab;
                        else if (grp_bucket != ab) multi_bucket = true;
                        grp.atoms.push_back(std::move(*na));
                    }
                } else {
                    if (pred.values.empty())
                        return std::unexpected("routing rule '" + rid + "': empty predicate '" + pred.kind + "'");
                    std::string uniform_kind;
                    bool heterogeneous = false;
                    std::vector<WorkspaceRulePredicateAtom> tmp_atoms;
                    tmp_atoms.reserve(pred.values.size());
                    for (auto const& v : pred.values) {
                        int ab = 0;
                        auto na = normalize_atom(pred.kind, v, ab);
                        if (!na) return std::unexpected(na.error());
                        if (grp_bucket == 0) grp_bucket = ab;
                        else if (grp_bucket != ab) multi_bucket = true;
                        if (uniform_kind.empty()) uniform_kind = na->kind;
                        else if (uniform_kind != na->kind) heterogeneous = true;
                        tmp_atoms.push_back(std::move(*na));
                    }
                    if (heterogeneous) {
                        grp.kind = "or";
                        grp.atoms = std::move(tmp_atoms);
                    } else {
                        grp.kind = std::move(uniform_kind);
                        grp.values.reserve(tmp_atoms.size());
                        for (auto& a : tmp_atoms) grp.values.push_back(std::move(a.value));
                    }
                }
                if (multi_bucket) {
                    bucket_counts[0] = 2; // force predicate_groups
                } else {
                    ++bucket_counts[static_cast<std::size_t>(grp_bucket)];
                }
                groups.push_back(std::move(grp));
            }
            return {};
        };

        if (!r.or_branches.empty()) {
            out.or_branches.reserve(r.or_branches.size());
            for (auto const& br : r.or_branches) {
                if (br.predicates.empty())
                    return provider_error("routing rule '", rid, "': logical 'or' branch has no predicates");
                WorkspaceRuleBranch wbr{.invert = br.invert};
                std::array<std::size_t, 11> bc{};
                if (auto ok = convert_preds(br.predicates, wbr.predicate_groups, bc); !ok)
                    return std::unexpected(ok.error());
                out.or_branches.push_back(std::move(wbr));
            }
            out.scope = "routing_only";
            return out;
        }

        std::vector<ParsedRulePredicate> src_preds = r.predicates;
        if (src_preds.empty() && !r.kind.empty()) src_preds.push_back({r.kind, {r.value}});
        if (src_preds.empty())
            return provider_error("routing rule '", rid, "': rule has no representable predicates");

        std::array<std::size_t, 11> bucket_counts{};
        std::vector<WorkspaceRulePredicateGroup> groups;
        if (auto ok = convert_preds(src_preds, groups, bucket_counts); !ok) return std::unexpected(ok.error());

        bool has_bucket_collision = std::ranges::any_of(bucket_counts, [](std::size_t c) { return c > 1; });
        if (has_bucket_collision) {
            out.predicate_groups = std::move(groups);
            out.scope = "routing_only";
            return out;
        }
        auto push_flat = [&](std::string_view k, std::string const& v) {
            if (k == "domain") out.domains.push_back("full:" + v);
            else if (k == "domain-suffix") out.domains.push_back("domain:" + v);
            else if (k == "domain-keyword") out.domains.push_back("keyword:" + v);
            else if (k == "domain-regex") out.domains.push_back("regexp:" + v);
            else if (k == "domain-wildcard") out.domains.push_back(v);
            else if (k == "ip-cidr") out.ips.push_back(v);
            else if (k == "ip-is-private") out.ips.push_back("private");
            else if (k == "source-ip-cidr") out.source_ips.push_back(v);
            else if (k == "source-ip-is-private") out.source_ips.push_back("private");
            else if (k == "rule-set") out.rule_sets.push_back(v);
            else if (k == "port" || k == "port-range") out.ports.push_back(v);
            else if (k == "source-port" || k == "source-port-range") out.source_ports.push_back(v);
            else if (k == "network") out.networks.push_back(v);
            else if (k == "protocol") out.protocols.push_back(v);
            else if (k == "process-name" || k == "process-path") out.desktop_process.push_back(v);
            else if (k == "package-name") out.android_packages.push_back(v);
        };
        for (auto const& grp : groups) {
            if (!grp.atoms.empty()) {
                for (auto const& a : grp.atoms) push_flat(a.kind, a.value);
            } else {
                for (auto const& v : grp.values) push_flat(grp.kind, v);
            }
        }
        bool has_non_dns = !out.ips.empty() || !out.source_ips.empty() || !out.ports.empty() ||
                           !out.source_ports.empty() || !out.networks.empty() || !out.protocols.empty() ||
                           !out.desktop_process.empty() || !out.android_packages.empty();
        if (out.invert || has_non_dns || (out.domains.empty() && out.rule_sets.empty()))
            out.scope = "routing_only";
        return out;
    }
}

namespace provider {
    using namespace ws_detail;

    namespace {
        struct CompiledFilter {
            std::string subscription_id;
            std::vector<rules::BoundedRegex> inc;
            std::vector<rules::BoundedRegex> exc;
            bool valid = true;
        };

        auto compile_group_filters(std::vector<WorkspaceGroupFilter> const& raw) -> std::vector<CompiledFilter> {
            std::vector<CompiledFilter> out;
            out.reserve(raw.size());
            for (auto const& f : raw) {
                CompiledFilter cf{.subscription_id = f.subscription_id};
                if (!f.include_regex.empty()) {
                    if (auto r = compile_filter_regex(f.include_regex)) cf.inc = std::move(*r);
                    else cf.valid = false;
                }
                if (cf.valid && !f.exclude_regex.empty()) {
                    if (auto r = compile_filter_regex(f.exclude_regex)) cf.exc = std::move(*r);
                    else cf.valid = false;
                }
                if (cf.valid) out.push_back(std::move(cf));
            }
            return out;
        }

        auto matches_compiled_filters(WorkspaceOutbound const& ob, std::vector<CompiledFilter> const& filters) -> bool {
            for (auto const& f : filters) {
                bool sub_ok = (f.subscription_id == "*" || f.subscription_id.empty()) ||
                              (f.subscription_id == "manual" && ob.subscription_id.empty()) ||
                              (ob.subscription_id == f.subscription_id);
                if (!sub_ok) continue;
                auto hay = !ob.name.empty() ? ob.name : ob.tag;
                if (!f.inc.empty() && !std::ranges::any_of(f.inc, [&](auto const& re) { return re.search(hay) || re.search(ob.tag); }))
                    continue;
                if (!f.exc.empty() && std::ranges::any_of(f.exc, [&](auto const& re) { return re.search(hay) || re.search(ob.tag); }))
                    continue;
                return true;
            }
            return false;
        }
    }

    auto parsed_proxy_to_workspace_node(ParsedProxy const& p) -> WorkspaceNode {
        return convert_parsed_proxy_to_workspace_node(p);
    }

    auto reconcile_workspace_references(Workspace& ws, std::vector<WorkspaceDiagnostic>& diagnostics,
                                        std::vector<std::string>& warnings) -> void {
        // 1. Validate leaf-only detour_target chains (fail-closed -> detour_broken, never bypass relay!)
        std::unordered_map<std::string, std::size_t> ob_idx;
        std::unordered_set<std::string> group_ids;
        ob_idx.reserve(ws.outbounds.size());
        for (std::size_t i = 0; i < ws.outbounds.size(); ++i) ob_idx.emplace(ws.outbounds[i].id, i);
        for (auto const& g : ws.groups) group_ids.insert(g.id);

        std::vector<int> color(ws.outbounds.size(), 0); // 0=unvisited, 1=visiting, 2=clean, 3=broken
        auto check_detour = [&](auto&& self, std::size_t idx) -> bool {
            if (color[idx] == 2) return true;
            if (color[idx] == 3) return false;
            auto& ob = ws.outbounds[idx];
            if (ob.detour_broken && ob.detour_target.empty()) { color[idx] = 3; return false; }
            auto dt = trim(ob.detour_target);
            if (dt.empty() || lower_ascii(dt) == "direct") {
                ob.detour_broken = false;
                color[idx] = 2;
                return true;
            }
            if (color[idx] == 1) {
                ob.detour_broken = true;
                color[idx] = 3;
                std::string msg = "outbound '" + ob.id + "' detour_target forms a cycle";
                warnings.push_back(msg);
                diagnostics.push_back({"detour_broken", ob.id, std::move(msg)});
                return false;
            }
            color[idx] = 1;
            auto norm = normalize_target_ref(dt);
            auto it = ob_idx.find(norm);
            if (it == ob_idx.end() || group_ids.contains(norm) || norm == "block" || it->second == idx) {
                ob.detour_broken = true;
                color[idx] = 3;
                std::string msg = "outbound '" + ob.id + "' detour_target '" + ob.detour_target + "' missing or not a leaf outbound";
                warnings.push_back(msg);
                diagnostics.push_back({"detour_broken", ob.id, std::move(msg)});
                return false;
            }
            if (!self(self, it->second)) {
                ob.detour_broken = true;
                color[idx] = 3;
                std::string msg = "outbound '" + ob.id + "' depends on broken detour '" + ob.detour_target + "'";
                warnings.push_back(msg);
                diagnostics.push_back({"detour_broken", ob.id, std::move(msg)});
                return false;
            }
            ob.detour_broken = false;
            color[idx] = 2;
            return true;
        };
        for (std::size_t i = 0; i < ws.outbounds.size(); ++i) (void)check_detour(check_detour, i);

        // Validate subscription default_detour_target fail-closed
        for (auto& sub : ws.subscriptions) {
            auto dt = trim(sub.default_detour_target);
            if (dt.empty() || lower_ascii(dt) == "direct") {
                sub.default_detour_broken = false;
                continue;
            }
            auto it = ob_idx.find(std::string(dt));
            bool alive = (it != ob_idx.end() && !ws.outbounds[it->second].detour_broken);
            sub.default_detour_broken = !alive;
            if (!alive) {
                std::string msg = "subscription '" + sub.id + "' default_detour_target '" + sub.default_detour_target + "' missing or broken";
                warnings.push_back(msg);
                diagnostics.push_back({"detour_broken", sub.id, std::move(msg)});
            }
        }

        std::unordered_set<std::string> alive_obs;
        alive_obs.reserve(ws.outbounds.size());
        for (auto const& ob : ws.outbounds) if (!ob.detour_broken) alive_obs.insert(ob.id);

        // 2. Compile group filters once & compute surviving members bottom-up
        std::vector<std::vector<CompiledFilter>> compiled(ws.groups.size());
        std::unordered_set<std::string> alive_groups;
        for (std::size_t i = 0; i < ws.groups.size(); ++i) {
            compiled[i] = compile_group_filters(ws.groups[i].filters);
            alive_groups.insert(ws.groups[i].id);
        }

        std::vector<std::vector<std::string>> surviving(ws.groups.size());
        for (;;) {
            bool changed = false;
            for (std::size_t i = 0; i < ws.groups.size(); ++i) {
                auto const& g = ws.groups[i];
                if (!alive_groups.contains(g.id)) continue;
                surviving[i].clear();
                std::unordered_set<std::string> seen;
                for (auto const& raw_m : g.static_members) {
                    auto m = normalize_target_ref(raw_m);
                    if (m.empty() || m == g.id) continue;
                    bool ok = (m == "direct" || m == "block" || alive_obs.contains(m) || alive_groups.contains(m));
                    if (ok && seen.insert(m).second) surviving[i].push_back(m);
                }
                if (!compiled[i].empty()) {
                    for (auto const& ob : ws.outbounds) {
                        if (ob.detour_broken || !matches_compiled_filters(ob, compiled[i])) continue;
                        if (seen.insert(ob.id).second) surviving[i].push_back(ob.id);
                    }
                }
                if (surviving[i].empty()) {
                    alive_groups.erase(g.id);
                    changed = true;
                }
            }
            if (!changed) break;
        }

        for (std::size_t i = 0; i < ws.groups.size(); ++i) {
            auto& g = ws.groups[i];
            std::erase_if(g.static_members, [&](std::string const& raw_m) {
                auto m = normalize_target_ref(raw_m);
                return m.empty() || m == g.id ||
                       !(m == "direct" || m == "block" || alive_obs.contains(m) || alive_groups.contains(m));
            });
            if (surviving[i].empty()) {
                g.selected_target.clear();
                std::string msg = "Empty group: " + (!g.name.empty() ? g.name : g.id);
                warnings.push_back(msg);
                diagnostics.push_back({"empty_group", g.id, std::move(msg)});
            } else {
                auto norm_sel = normalize_target_ref(g.selected_target);
                if (norm_sel.empty() || !std::ranges::contains(surviving[i], norm_sel))
                    g.selected_target = surviving[i].front();
                else
                    g.selected_target = norm_sel;
            }
        }

        // 3. Routing schemes: quarantine missing rule targets; default_target -> grp_proxy if alive else block + warn
        auto is_live_target = [&](std::string_view raw) -> bool {
            auto norm = normalize_target_ref(raw);
            return norm == "direct" || norm == "block" || alive_obs.contains(norm) || alive_groups.contains(norm);
        };
        bool proxy_alive = alive_groups.contains(std::string(kCanonicalProxyGroupId));
        for (auto& sc : ws.routing_schemes) {
            for (auto& r : sc.rules) {
                if (is_live_target(r.target)) {
                    r.target = normalize_target_ref(r.target);
                    r.target_missing = false;
                } else {
                    r.target_missing = true;
                    std::string msg = "routing rule '" + r.id + "' quarantined: missing target '" + r.target + "'";
                    warnings.push_back(msg);
                    diagnostics.push_back({"rule_quarantined", r.id, std::move(msg)});
                }
            }
            if (is_live_target(sc.default_target)) {
                sc.default_target = normalize_target_ref(sc.default_target);
            } else {
                std::string prev = sc.default_target;
                sc.default_target = proxy_alive ? std::string(kCanonicalProxyGroupId) : std::string("block");
                std::string msg = "routing scheme '" + sc.id + "' default_target '" + prev +
                                  "' missing; fell back to " + sc.default_target;
                warnings.push_back(msg);
                diagnostics.push_back({"default_target_fallback", sc.id, std::move(msg)});
            }
        }
    }
}
