// Single O(N) topological Workspace v2 compiler, deterministic safety fuse & strict JSON serializer.
module provider.workspace_compose;
import std;
import provider.kdl_escape;
import config;
import glaze;
import provider.types;
import rules.regex;
import :detail;

namespace provider {
    using namespace ws_detail;

    namespace {
        struct CompiledGroupFilter {
            std::string subscription_id;
            std::vector<rules::BoundedRegex> inc, exc;
        };

        auto compile_filters_for_group(ComposeContext& ctx, WorkspaceGroup const& g) -> std::vector<CompiledGroupFilter> {
            std::vector<CompiledGroupFilter> out;
            out.reserve(g.filters.size());
            for (auto const& f : g.filters) {
                CompiledGroupFilter cf{.subscription_id = f.subscription_id};
                if (!f.include_regex.empty()) {
                    auto r = compile_filter_regex(f.include_regex);
                    if (!r) { ctx.warnings.push_back("invalid include_regex on group '" + g.id + "'"); continue; }
                    cf.inc = std::move(*r);
                }
                if (!f.exclude_regex.empty()) {
                    auto r = compile_filter_regex(f.exclude_regex);
                    if (!r) { ctx.warnings.push_back("invalid exclude_regex on group '" + g.id + "'"); continue; }
                    cf.exc = std::move(*r);
                }
                out.push_back(std::move(cf));
            }
            return out;
        }

        auto filter_matches(WorkspaceOutbound const& ob, std::vector<CompiledGroupFilter> const& filters) -> bool {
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

        auto parse_host_config(std::string_view host_json) -> std::expected<HostConfig, std::string> {
            if (host_json.size() > kMaxWorkspaceJsonBytes) return std::unexpected("host.json exceeds 8 MiB limit");
            HostConfig host{.schema_version = 0};
            if (auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(host, host_json))
                return std::unexpected("invalid host.json: " + format_json_error(
                    static_cast<std::uint32_t>(err.ec), err.count, err.custom_error_message, host_json));
            if (host.schema_version != 2)
                return std::unexpected(std::format(
                    "unsupported host schema_version {} (only schema_version 2 is supported)", host.schema_version));
            if (!host.workers_spec.empty() && !config::validate_workers_spec(host.workers_spec))
                return std::unexpected("invalid host workers_spec: " + host.workers_spec);
            return host;
        }
    }

    auto compose_workspace(std::string_view workspace_json, std::string_view host_json,
                           WorkspaceComposeOptions const& opts) -> WorkspaceComposeResult {
        WorkspaceComposeResult res{};
        auto host_r = parse_host_config(host_json);
        if (!host_r) { res.errors.push_back(host_r.error()); return res; }
        auto ws_r = load_workspace_v2(workspace_json);
        if (!ws_r) { res.errors.push_back(ws_r.error()); return res; }

        auto& host = *host_r;
        auto& ws = *ws_r;

        // If caller explicitly passed opts.active_profile_id, seed grp_proxy.selected_target or raw_config mode
        if (!opts.active_profile_id.empty()) {
            if (std::ranges::any_of(ws.raw_configs, [&](auto const& rc) { return rc.id == opts.active_profile_id; })) {
                ws.active_config_mode = "raw_config:" + opts.active_profile_id;
            } else {
                auto git = std::ranges::find(ws.groups, kCanonicalProxyGroupId, &WorkspaceGroup::id);
                if (git != ws.groups.end()) {
                    if (std::ranges::any_of(ws.outbounds, [&](auto const& o) { return o.id == opts.active_profile_id; }) ||
                        std::ranges::any_of(ws.groups, [&](auto const& g) { return g.id == opts.active_profile_id && g.id != kCanonicalProxyGroupId; })) {
                        git->selected_target = opts.active_profile_id;
                    }
                }
            }
        }

        ComposeContext ctx{ws, host, opts};
        ctx.resolved_ca_file = !host.ca_file.empty() ? host.ca_file : system_ca_path();
        ctx.eff_auto_detect_interface = host.auto_detect_interface;
        ctx.eff_find_process = host.find_process;
        ctx.outbound_by_id.reserve(ws.outbounds.size());
        ctx.group_by_id.reserve(ws.groups.size());
        for (auto const& o : ws.outbounds) if (!o.id.empty()) ctx.outbound_by_id.emplace(o.id, &o);
        for (auto const& g : ws.groups) if (!g.id.empty()) ctx.group_by_id.emplace(g.id, &g);
        for (auto const& s : ws.subscriptions) if (!s.id.empty()) ctx.sub_by_id.emplace(s.id, &s);
        for (auto const& a : ws.rule_sets) {
            if (a.tag.empty()) continue;
            ctx.asset_by_tag.emplace(a.tag, &a);
            if (lower_ascii(a.source_type) == "remote" && a.url.starts_with("https://"))
                ctx.any_workspace_remote_ruleset = true;
        }

        auto fail = [&](std::string msg) {
            ctx.rollback_secrets();
            res.warnings = std::move(ctx.warnings);
            res.diagnostics = std::move(ctx.diagnostics);
            res.omitted_group_ids = std::move(ctx.omitted_group_ids);
            res.quarantined_rule_ids = std::move(ctx.quarantined_rule_ids);
            res.errors.push_back(std::move(msg));
            return res;
        };

        // 1. Raw config mode (`active_config_mode == "raw_config:<id>"`)
        if (ws.active_config_mode.starts_with("raw_config:")) {
            auto raw_id = ws.active_config_mode.substr(11);
            auto it = std::ranges::find(ws.raw_configs, raw_id, &WorkspaceRawConfig::id);
            if (it == ws.raw_configs.end()) return fail("active raw_config not found: " + raw_id);
            bool sandbox = it->untrusted || !it->subscription_id.empty() || opts.untrusted_raw_kdl;
            auto overridden = compose_raw_kdl_with_host_override(ctx, it->kdl, sandbox, it->override_dns || opts.override_dns);
            if (!overridden) return fail(overridden.error());
            auto validated = config::parse_kdl(*overridden);
            if (!validated) return fail("KDL validation failed: " + validated.error());
            res.ok = true;
            res.active_tag = it->id;
            res.warnings = std::move(ctx.warnings);
            res.diagnostics = std::move(ctx.diagnostics);
            res.secret_files = std::move(ctx.secret_files);
            res.kdl = std::move(*overridden);
            return res;
        }

        // Fail-closed if an explicit active_profile_id points to a missing entity
        if (!opts.active_profile_id.empty()) {
            if (!ctx.outbound_by_id.contains(opts.active_profile_id) && !ctx.group_by_id.contains(opts.active_profile_id))
                return fail("active target not found: " + opts.active_profile_id);
        }
        if (ws.outbounds.empty() && ws.groups.empty()) return fail("workspace contains no outbounds or groups");

        // 2. O(N) 3-color topological pass over outbounds[].detour_target (leaf-only, cycle-checked, fail-closed!)
        std::size_t const n_obs = ws.outbounds.size();
        std::unordered_map<std::string, std::size_t> ob_index;
        ob_index.reserve(n_obs);
        for (std::size_t i = 0; i < n_obs; ++i) ob_index.emplace(ws.outbounds[i].id, i);

        std::vector<int> ob_color(n_obs, 0); // 0=unvisited, 1=visiting, 2=valid, 3=broken
        std::vector<std::size_t> ob_topo;
        ob_topo.reserve(n_obs);
        auto visit_ob = [&](auto&& self, std::size_t i) -> bool {
            if (ob_color[i] == 2) return true;
            if (ob_color[i] == 3) return false;
            auto const& ob = ws.outbounds[i];
            if (ob.detour_broken) {
                ob_color[i] = 3;
                ctx.add_diagnostic("detour_broken", ob.id, "outbound '" + ob.id + "' excluded: detour_broken");
                return false;
            }
            if (ob_color[i] == 1) {
                ob_color[i] = 3;
                ctx.add_diagnostic("detour_broken", ob.id, "outbound '" + ob.id + "' excluded: detour cycle");
                return false;
            }
            ob_color[i] = 1;
            auto dt = trim(ob.detour_target);
            if (!dt.empty() && lower_ascii(dt) != "direct") {
                auto norm = normalize_target_ref(dt);
                auto dit = ob_index.find(norm);
                if (dit == ob_index.end() || ctx.group_by_id.contains(norm) || dit->second == i ||
                    outbound_is_xhttp_vless(ob) || outbound_is_xhttp_vless(ws.outbounds[dit->second])) {
                    ob_color[i] = 3;
                    ctx.add_diagnostic("detour_broken", ob.id, "outbound '" + ob.id + "' excluded: invalid detour_target '" + ob.detour_target + "'");
                    return false;
                }
                if (!self(self, dit->second)) {
                    ob_color[i] = 3;
                    ctx.add_diagnostic("detour_broken", ob.id, "outbound '" + ob.id + "' excluded: broken detour_target '" + ob.detour_target + "'");
                    return false;
                }
            }
            ob_color[i] = 2;
            ob_topo.push_back(i);
            return true;
        };
        for (std::size_t i = 0; i < n_obs; ++i) (void)visit_ob(visit_ob, i);
        if (!opts.active_profile_id.empty()) {
            if (auto it = ob_index.find(opts.active_profile_id); it != ob_index.end() && ob_color[it->second] == 3)
                return fail("active outbound '" + opts.active_profile_id + "' has broken detour_target");
        }

        // 3. O(N) Group filter evaluation & bottom-up topological liveness (breaking group cycles, excluding empty groups)
        std::size_t const n_grps = ws.groups.size();
        std::unordered_map<std::string, std::size_t> grp_index;
        grp_index.reserve(n_grps);
        for (std::size_t i = 0; i < n_grps; ++i) grp_index.emplace(ws.groups[i].id, i);

        auto is_routable_outbound = [](WorkspaceOutbound const& ob) -> bool {
            return !(ob.kind != "custom_kdl" && lower_ascii(ob.node.protocol) == "tailscale" && ob.node.extra.endpoint_system);
        };
        std::vector<std::vector<std::string>> grp_members(n_grps);
        for (std::size_t gi = 0; gi < n_grps; ++gi) {
            auto const& g = ws.groups[gi];
            std::unordered_set<std::string> seen;
            for (auto const& raw_m : g.static_members) {
                auto m = normalize_target_ref(raw_m);
                if (m.empty() || m == g.id) continue;
                bool ok = (m == "direct" || m == "block" || grp_index.contains(m) ||
                           (ob_index.contains(m) && ob_color[ob_index[m]] == 2 && is_routable_outbound(ws.outbounds[ob_index[m]])));
                if (ok && seen.insert(m).second) grp_members[gi].push_back(std::move(m));
            }
            if (!g.filters.empty()) {
                auto compiled = compile_filters_for_group(ctx, g);
                for (std::size_t oi = 0; oi < n_obs; ++oi) {
                    if (ob_color[oi] != 2 || !is_routable_outbound(ws.outbounds[oi])) continue;
                    if (filter_matches(ws.outbounds[oi], compiled) && seen.insert(ws.outbounds[oi].id).second)
                        grp_members[gi].push_back(ws.outbounds[oi].id);
                }
            }
        }

        // Break group cycles via O(G+E) DFS & compute topological order
        std::vector<int> grp_color(n_grps, 0);
        std::vector<std::size_t> grp_topo;
        grp_topo.reserve(n_grps);
        auto visit_grp = [&](auto&& self, std::size_t gi) -> void {
            if (grp_color[gi] == 2) return;
            grp_color[gi] = 1;
            std::vector<std::string> clean;
            clean.reserve(grp_members[gi].size());
            for (auto const& m : grp_members[gi]) {
                if (auto it = grp_index.find(m); it != grp_index.end()) {
                    if (grp_color[it->second] == 1) {
                        ctx.warnings.push_back("broken cycle in group '" + ws.groups[gi].id + "' -> '" + m + "'");
                        continue;
                    }
                    self(self, it->second);
                }
                clean.push_back(m);
            }
            grp_members[gi] = std::move(clean);
            grp_color[gi] = 2;
            grp_topo.push_back(gi);
        };
        for (std::size_t gi = 0; gi < n_grps; ++gi) visit_grp(visit_grp, gi);

        // 4. Compute stable transitive closure across ALL routing schemes, ALL groups, DNS detours & detour chains
        //    + Optional host.max_emitted_outbounds budget (0 = unbounded, aligned with sing-box)
        std::size_t const max_obs = host.max_emitted_outbounds
            ? static_cast<std::size_t>(host.max_emitted_outbounds)
            : std::numeric_limits<std::size_t>::max();
        std::unordered_set<std::size_t> closure_obs;
        auto mark_ob_closure = [&](auto&& self, std::size_t idx) -> void {
            if (ob_color[idx] != 2 || !closure_obs.insert(idx).second) return;
            auto dt = trim(ws.outbounds[idx].detour_target);
            if (!dt.empty() && lower_ascii(dt) != "direct") {
                if (auto dit = ob_index.find(normalize_target_ref(dt)); dit != ob_index.end()) self(self, dit->second);
            }
        };
        auto mark_ref = [&](std::string_view ref) {
            auto norm = normalize_target_ref(ref);
            if (auto it = ob_index.find(norm); it != ob_index.end()) mark_ob_closure(mark_ob_closure, it->second);
        };
        for (auto const& sc : ws.routing_schemes) {
            mark_ref(sc.default_target);
            for (auto const& r : sc.rules) if (r.enabled && !r.target_missing) mark_ref(r.target);
        }
        mark_ref(ws.dns.simple.remote_detour_target);
        for (auto const& cs : ws.dns.simple.custom_servers) mark_ref(cs.detour_target);
        for (auto const& hc : ws.http_clients) mark_ref(hc.detour_target);
        for (std::size_t gi = 0; gi < n_grps; ++gi) {
            for (auto const& m : grp_members[gi]) mark_ref(m);
            if (!ws.groups[gi].selected_target.empty()) mark_ref(ws.groups[gi].selected_target);
        }
        if (!opts.active_profile_id.empty()) mark_ref(opts.active_profile_id);
        for (std::size_t oi = 0; oi < n_obs; ++oi) {
            if (!is_routable_outbound(ws.outbounds[oi])) mark_ob_closure(mark_ob_closure, oi);
        }

        std::unordered_set<std::size_t> kept_obs;
        if (closure_obs.size() <= max_obs) {
            kept_obs = closure_obs;
        } else {
            auto add_chain = [&](std::size_t start) {
                std::vector<std::size_t> chain;
                for (std::size_t cur = start; ; ) {
                    if (kept_obs.contains(cur)) break;
                    chain.push_back(cur);
                    auto dt = trim(ws.outbounds[cur].detour_target);
                    if (dt.empty() || lower_ascii(dt) == "direct") break;
                    auto dit = ob_index.find(normalize_target_ref(dt));
                    if (dit == ob_index.end()) break;
                    cur = dit->second;
                }
                if (kept_obs.size() + chain.size() <= max_obs)
                    for (std::size_t idx : chain) kept_obs.insert(idx);
            };
            std::string active_sub_id;
            auto seed_selected = [&](std::string_view ref) {
                auto norm = normalize_target_ref(ref);
                if (auto it = ob_index.find(norm); it != ob_index.end() && closure_obs.contains(it->second)) {
                    add_chain(it->second);
                    if (active_sub_id.empty()) active_sub_id = ws.outbounds[it->second].subscription_id;
                }
            };
            // Tier 1: selected leaves, scheme defaults/rules, DNS detours
            if (!opts.active_profile_id.empty()) seed_selected(opts.active_profile_id);
            for (auto const& g : ws.groups) seed_selected(g.selected_target);
            for (auto const& sc : ws.routing_schemes) {
                seed_selected(sc.default_target);
                for (auto const& r : sc.rules) if (r.enabled && !r.target_missing) seed_selected(r.target);
            }
            seed_selected(ws.dns.simple.remote_detour_target);
            for (auto const& cs : ws.dns.simple.custom_servers) seed_selected(cs.detour_target);
            for (auto const& hc : ws.http_clients) seed_selected(hc.detour_target);
            // Tier 2: pinned -> Tier 3: manual -> Tier 4: active-sub -> Tier 5: remaining
            for (int tier = 0; tier < 4 && kept_obs.size() < max_obs; ++tier) {
                for (std::size_t idx = 0; idx < n_obs && kept_obs.size() < max_obs; ++idx) {
                    if (!closure_obs.contains(idx) || kept_obs.contains(idx)) continue;
                    auto const& ob = ws.outbounds[idx];
                    bool take = (tier == 0 && ob.pinned) ||
                                (tier == 1 && ob.subscription_id.empty()) ||
                                (tier == 2 && !active_sub_id.empty() && ob.subscription_id == active_sub_id) ||
                                (tier == 3);
                    if (take) add_chain(idx);
                }
            }
            ctx.add_diagnostic("outbound_capped", "host.max_emitted_outbounds",
                std::format("emitted outbounds capped to {} of {} live outbounds by max_emitted_outbounds",
                            kept_obs.size(), closure_obs.size()));
        }

        // 5. Emit kept physical outbounds & endpoints ONCE in topological detour order (zero map copies!)
        std::vector<std::string> emitted_ob_kdl, emitted_ep_kdl;
        emitted_ob_kdl.reserve(kept_obs.size());
        std::unordered_set<std::string> failed_ob_ids;
        std::string active_ob_error;
        for (std::size_t idx : ob_topo) {
            if (!kept_obs.contains(idx)) continue;
            auto const& ob = ws.outbounds[idx];
            std::string detour_tag;
            if (auto dt = trim(ob.detour_target); !dt.empty() && lower_ascii(dt) != "direct") {
                detour_tag = ctx.resolve_target_tag(dt);
                if (detour_tag.empty()) {
                    failed_ob_ids.insert(ob.id);
                    ctx.add_diagnostic("detour_broken", ob.id, "outbound '" + ob.id + "' skipped: detour failed to emit");
                    continue;
                }
            }
            auto kdl = (ob.kind == "custom_kdl")
                ? emit_custom_outbound(ctx, ob.custom_kdl, ob.tag, ob.name, detour_tag)
                : emit_node_outbound(ctx, ob.node, ob.tag, ob.name, detour_tag);
            if (!kdl) {
                failed_ob_ids.insert(ob.id);
                if (ob.id == opts.active_profile_id) active_ob_error = kdl.error();
                ctx.add_diagnostic("outbound_invalid", ob.id, "skipped invalid outbound '" + ob.id + "': " + kdl.error());
                continue;
            }
            if (is_routable_outbound(ob)) {
                ctx.target_tag_by_id.emplace(ob.id, ob.tag);
                ctx.emitted_outbound_tags.push_back(ob.tag);
                if (ob.kind == "custom_kdl" || node_is_datagram_capable(ob.node)) ctx.datagram_capable_tags.insert(ob.tag);
            }
            if (kdl->starts_with("  endpoint ") || kdl->starts_with("endpoint ")) emitted_ep_kdl.push_back(std::move(*kdl));
            else emitted_ob_kdl.push_back(std::move(*kdl));
        }
        if (!active_ob_error.empty()) return fail(active_ob_error);
        if (!closure_obs.empty() && emitted_ob_kdl.empty() && emitted_ep_kdl.empty()) {
            std::string reason = ctx.warnings.empty() ? "no valid outbounds could be emitted" : ctx.warnings.back();
            return fail(reason);
        }

        // 6. Emit non-empty groups in topological order (never emit 0-member group!)
        std::vector<std::string> emitted_grp_kdl;
        emitted_grp_kdl.reserve(n_grps);
        std::unordered_map<std::string, std::vector<std::string>> emitted_grp_members;
        std::unordered_map<std::string, std::string> emitted_grp_selected;
        for (std::size_t gi : grp_topo) {
            auto const& g = ws.groups[gi];
            std::vector<std::string> mtags;
            mtags.reserve(grp_members[gi].size());
            std::unordered_set<std::string> seen_t;
            bool all_dgram = true;
            for (auto const& m : grp_members[gi]) {
                auto tag = ctx.resolve_target_tag(m);
                if (tag.empty() || !seen_t.insert(tag).second) continue;
                if (tag != "direct" && tag != "block" && !ctx.datagram_capable_tags.contains(tag)) all_dgram = false;
                mtags.push_back(std::move(tag));
            }
            if (mtags.empty()) {
                ctx.omitted_group_ids.push_back(g.id);
                ctx.add_diagnostic("empty_group", g.id, "Empty group '" + (!g.name.empty() ? g.name : g.id) + "' omitted from KDL");
                continue;
            }
            std::string sel_tag = ctx.resolve_target_tag(g.selected_target);
            if (sel_tag.empty() || !std::ranges::contains(mtags, sel_tag)) sel_tag = mtags.front();
            ctx.target_tag_by_id.emplace(g.id, g.tag);
            if (lower_ascii(g.mode) != "selector") ctx.non_manual_group_tags.insert(g.tag);
            if (all_dgram) ctx.datagram_capable_tags.insert(g.tag);
            emitted_grp_kdl.push_back(emit_group_outbound(g, g.tag, mtags, sel_tag));
            emitted_grp_selected.emplace(g.tag, sel_tag);
            emitted_grp_members.emplace(g.tag, std::move(mtags));
        }

        // 7. Select active routing scheme & emit DNS, stable http-clients, routing
        WorkspaceRoutingScheme default_scheme{.id = "rs_default", .name = "Default", .default_target = std::string(kCanonicalProxyGroupId)};
        WorkspaceRoutingScheme const* active_scheme = &default_scheme;
        if (!ws.active_routing_scheme_id.empty()) {
            auto it = std::ranges::find(ws.routing_schemes, ws.active_routing_scheme_id, &WorkspaceRoutingScheme::id);
            if (it != ws.routing_schemes.end()) active_scheme = &*it;
        }
        if (active_scheme == &default_scheme && !ws.routing_schemes.empty()) active_scheme = &ws.routing_schemes.front();

        kdl_emit::Writer routing_os, dns_os, http_clients_os;
        if (auto ok = emit_routing_and_dns(ctx, *active_scheme, routing_os, dns_os, http_clients_os); !ok)
            return fail(ok.error());

        // 8. Assemble final KDL (deterministic outbounds order across all schemes!)
        kdl_emit::Writer full;
        emit_host_header(ctx, full);
        if (auto ok = emit_host_inbounds(ctx, full); !ok) return fail(ok.error());
        full << "outbounds {\n";
        if (ctx.eff_auto_detect_interface) full << "  auto-detect-interface #true\n";
        emit_direct_and_block(ctx, full);
        for (auto const& k : emitted_ob_kdl) full << k;
        for (auto const& k : emitted_grp_kdl) full << k;
        full << "}\n";
        if (!emitted_ep_kdl.empty()) {
            full << "endpoints {\n";
            for (auto const& k : emitted_ep_kdl) full << k;
            full << "}\n";
        }
        full << dns_os.view() << http_clients_os.view() << routing_os.view();
        std::string final_kdl = std::move(full).finish();

        // 9. Mandatory full in-memory validation via Core parser
        auto validated = config::parse_kdl(final_kdl);
        if (!validated) return fail("KDL validation failed: " + validated.error());

        // 10. Optional prev-gen-safe orphan secret GC (only on successful compose!)
        if (opts.gc_orphan_secrets && !opts.secrets_dir.empty()) {
            std::vector<std::string> extra_kdl;
            for (auto const& o : ws.outbounds) if (!o.custom_kdl.empty()) extra_kdl.push_back(o.custom_kdl);
            for (auto const& rc : ws.raw_configs) if (!rc.kdl.empty()) extra_kdl.push_back(rc.kdl);
            (void)gc_orphan_secrets(opts.secrets_dir, ctx.secret_files, opts.previous_secret_files, extra_kdl);
        }

        // Populate result summary fields
        if (auto pt = ctx.resolve_target_tag(kCanonicalProxyGroupId); !pt.empty()) {
            res.selector_tag = pt;
            if (auto mit = emitted_grp_members.find(pt); mit != emitted_grp_members.end()) res.selector_members = mit->second;
            if (auto sit = emitted_grp_selected.find(pt); sit != emitted_grp_selected.end()) res.active_tag = sit->second;
        }
        if (!opts.active_profile_id.empty()) {
            if (auto t = ctx.resolve_target_tag(opts.active_profile_id); !t.empty()) res.active_tag = t;
        }
        if (res.active_tag.empty() && !ctx.emitted_outbound_tags.empty()) res.active_tag = ctx.emitted_outbound_tags.front();

        res.ok = true;
        res.emitted_outbound_tags = std::move(ctx.emitted_outbound_tags);
        res.omitted_group_ids = std::move(ctx.omitted_group_ids);
        res.quarantined_rule_ids = std::move(ctx.quarantined_rule_ids);
        res.diagnostics = std::move(ctx.diagnostics);
        res.warnings = std::move(ctx.warnings);
        res.secret_files = std::move(ctx.secret_files);
        res.kdl = std::move(final_kdl);
        return res;
    }

    auto serialize_compose_result_json(WorkspaceComposeResult const& r) -> std::string {
        std::string out = "{\"ok\":";
        out += r.ok ? "true" : "false";
        out += ",\"active_tag\":"; out += json_quote(r.active_tag);
        out += ",\"selector_tag\":"; out += json_quote(r.selector_tag);
        out += ",\"selector_members\":"; append_json_string_array(out, r.selector_members);
        out += ",\"emitted_outbound_tags\":"; append_json_string_array(out, r.emitted_outbound_tags);
        out += ",\"omitted_group_ids\":"; append_json_string_array(out, r.omitted_group_ids);
        out += ",\"quarantined_rule_ids\":"; append_json_string_array(out, r.quarantined_rule_ids);
        out += ",\"diagnostics\":"; append_json_diagnostics(out, r.diagnostics);
        out += ",\"warnings\":"; append_json_string_array(out, r.warnings);
        out += ",\"errors\":"; append_json_string_array(out, r.errors);
        out += ",\"secret_files\":"; append_json_string_array(out, r.secret_files);
        out += ",\"kdl\":"; out += json_quote(r.kdl);
        out += "}\n";
        return out;
    }
}
