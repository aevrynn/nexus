// Canonical Core 5-tier identity-preserving subscription matcher & full_config importer.
module provider.workspace_compose;
import std;
import glaze;
import provider;
import provider.kdl_escape;
import provider.types;
import rules.regex;
import :detail;

namespace provider {
    using namespace ws_detail;

    namespace {
        auto tier1_key(WorkspaceOutbound const& o) -> std::string {
            auto const& n = o.node;
            return std::format("{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                lower_ascii(n.protocol), lower_ascii(n.server), n.port, n.username, n.password,
                lower_ascii(n.method), n.flow, n.encryption, lower_ascii(n.tls.sni), n.tls.reality_public_key,
                n.tls.reality_mldsa65_verify, lower_ascii(n.transport.type), n.transport.path, n.transport.service_name, o.name);
        }
        auto tier2_key(WorkspaceOutbound const& o) -> std::string {
            auto const& n = o.node;
            return std::format("{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                lower_ascii(n.protocol), lower_ascii(n.server), n.port, n.username, n.password,
                lower_ascii(n.method), n.flow, n.encryption, lower_ascii(n.tls.sni), n.tls.reality_public_key,
                n.tls.reality_mldsa65_verify, lower_ascii(n.transport.type), n.transport.path, n.transport.service_name);
        }
        auto tier3_key(WorkspaceOutbound const& o) -> std::string {
            auto const& n = o.node;
            return std::format("{}|{}|{}|{}|{}", lower_ascii(n.protocol), lower_ascii(n.server),
                               n.port, lower_ascii(n.transport.type), o.name);
        }
        auto tier4_key(WorkspaceOutbound const& o) -> std::string {
            return std::format("{}|{}|{}", lower_ascii(o.node.protocol), lower_ascii(o.node.server), o.node.port);
        }
        auto tier5_key(WorkspaceOutbound const& o) -> std::string {
            auto nm = trim(o.name);
            return nm.empty() ? std::string{} : std::format("{}|{}", lower_ascii(o.node.protocol), nm);
        }

        auto resolve_ws_ref(std::string const& raw, std::string const& kdl_hint,
                            bool is_direct, bool is_block, bool is_singbox,
                            std::unordered_map<std::string, std::string> const& raw_to_ref) -> std::string {
            if (is_direct) return "direct";
            if (is_block) return "block";
            if (!raw.empty() && raw != "direct" && raw != "block") {
                if (auto it = raw_to_ref.find(raw); it != raw_to_ref.end()) return it->second;
            }
            if (!kdl_hint.empty() && kdl_hint != "direct" && kdl_hint != "block") {
                if (auto it = raw_to_ref.find(kdl_hint); it != raw_to_ref.end()) return it->second;
            }
            if (is_singbox) {
                if (raw == "direct" || raw == "block") return raw;
                auto norm = normalize_target_ref(raw);
                if (norm == "direct" || norm == "block" || norm == kCanonicalProxyGroupId)
                    return "unresolved:" + raw;
                return raw;
            }
            auto norm = normalize_target_ref(raw);
            if (norm == "direct" || norm == "block") return norm;
            if (auto it = raw_to_ref.find(norm); it != raw_to_ref.end()) return it->second;
            return norm;
        }

        auto import_full_config_graph(
            Workspace& ws, WorkspaceSubscription const& sub, ParsedDocument const& doc,
            std::unordered_map<std::string, std::string> const& raw_name_to_id,
            std::unordered_set<std::string>& used_ids, std::unordered_set<std::string>& used_tags,
            bool allow_external_files, WorkspaceRefreshResult& res) -> std::expected<void, std::string> {
            std::vector<WorkspaceGroup> kept_groups, old_sub_groups;
            for (auto& g : ws.groups) {
                if (g.subscription_id == sub.id) old_sub_groups.push_back(std::move(g));
                else kept_groups.push_back(std::move(g));
            }
            std::vector<bool> grp_used(old_sub_groups.size(), false);
            std::vector<WorkspaceGroup> new_groups;
            std::unordered_map<std::string, std::string> raw_to_ref = raw_name_to_id;
            for (std::size_t gi = 0; gi < doc.groups.size(); ++gi) {
                auto const& pg = doc.groups[gi];
                std::string src_name = !pg.display_name.empty() ? pg.display_name : pg.name;
                if (src_name.empty()) continue;
                std::optional<std::size_t> match_i;
                for (std::size_t oi = 0; oi < old_sub_groups.size(); ++oi) {
                    if (grp_used[oi]) continue;
                    auto const& og = old_sub_groups[oi];
                    auto const& key = !og.source_name.empty() ? og.source_name : og.name;
                    if (key == src_name) { match_i = oi; break; }
                }
                WorkspaceGroup ng{};
                if (match_i) {
                    grp_used[*match_i] = true;
                    ng.id = old_sub_groups[*match_i].id;
                    ng.tag = old_sub_groups[*match_i].tag;
                    ng.selected_target = old_sub_groups[*match_i].selected_target;
                    ng.name = !old_sub_groups[*match_i].name.empty() ? old_sub_groups[*match_i].name : src_name;
                    ++res.matched_groups;
                } else {
                    auto fresh = make_fresh_v2_id("grp_", used_ids);
                    if (!fresh) return std::unexpected(fresh.error());
                    ng.id = *fresh;
                    ng.tag = *fresh;
                    used_tags.insert(ng.tag);
                    ng.name = src_name;
                    ++res.added_groups;
                }
                ng.source_name = src_name;
                ng.subscription_id = sub.id;
                ng.mode = pg.type.empty() ? "selector" : pg.type;
                ng.probe = {.url = pg.probe_url, .interval_ms = pg.interval_ms, .timeout_ms = pg.timeout_ms,
                            .tolerance_ms = pg.tolerance_ms, .concurrency = 8, .idle_timeout_ms = 1800000,
                            .expected_status = pg.expected_status};
                ng.interrupt_exist_connections = pg.interrupt_exist_connections;
                ng.sort_order = static_cast<std::int32_t>(gi + 1);
                if (src_name != "direct" && src_name != "block") raw_to_ref.try_emplace(src_name, ng.id);
                if (pg.name != "direct" && pg.name != "block") raw_to_ref.try_emplace(pg.name, ng.id);
                new_groups.push_back(std::move(ng));
            }
            bool const is_sb = (doc.detected_format == ProviderFormat::singbox_json);
            for (bool u : grp_used) if (!u) ++res.removed_groups;
            for (std::size_t gi = 0, ni = 0; gi < doc.groups.size() && ni < new_groups.size(); ++gi) {
                auto const& pg = doc.groups[gi];
                if (pg.display_name.empty() && pg.name.empty()) continue;
                auto& ng = new_groups[ni++];
                for (auto const& m : pg.members) {
                    if (auto it = raw_to_ref.find(m); it != raw_to_ref.end()) {
                        ng.static_members.push_back(it->second);
                    } else if (m == "direct" || m == "block") {
                        ng.static_members.push_back(m);
                    } else if (!is_sb) {
                        auto norm = normalize_target_ref(m);
                        if (norm == "direct" || norm == "block") ng.static_members.push_back(norm);
                    }
                }
                if (ng.selected_target.empty() && !pg.selected.empty()) {
                    ng.selected_target = resolve_ws_ref(pg.selected, pg.selected, false, false, is_sb, raw_to_ref);
                }
                kept_groups.push_back(std::move(ng));
            }
            ws.groups = std::move(kept_groups);

            std::erase_if(ws.http_clients, [&](auto const& hc) { return hc.source_subscription_id == sub.id; });
            for (auto const& hc : doc.http_clients) {
                if (hc.tag.empty()) continue;
                WorkspaceHttpClient whc{
                    .tag = hc.tag, .domain_resolver = hc.domain_resolver,
                    .ca_file = allow_external_files ? hc.ca_file : std::string{}, .source_subscription_id = sub.id,
                };
                if (hc.detour_is_direct) {
                    whc.detour_target = "direct";
                } else if (!hc.detour_raw.empty() || !hc.detour.empty()) {
                    auto const& raw_dt = !hc.detour_raw.empty() ? hc.detour_raw : hc.detour;
                    whc.detour_target = resolve_ws_ref(raw_dt, hc.detour, false, false, is_sb, raw_to_ref);
                }
                ws.http_clients.push_back(std::move(whc));
            }
            if (!doc.default_http_client.empty()) ws.default_http_client = doc.default_http_client;
            else if (!ws.default_http_client.empty() &&
                     std::ranges::none_of(ws.http_clients, [&](auto const& hc) { return hc.tag == ws.default_http_client; }))
                ws.default_http_client.clear();

            std::erase_if(ws.rule_sets, [&](auto const& a) { return a.source_subscription_id == sub.id; });
            for (auto const& rs : doc.rule_sets) {
                if (rs.source_type != "remote" || !rs.url.starts_with("https://")) {
                    res.warnings.push_back("skipped non-HTTPS/local rule-set '" + rs.tag + "' from subscription");
                    continue;
                }
                WorkspaceRuleSetAsset asset{
                    .tag = rs.tag, .source_type = "remote", .format = rs.format, .url = rs.url,
                    .sha256 = rs.sha256,
                    .http_client = !rs.http_client.empty() ? rs.http_client : doc.default_http_client,
                    .source_subscription_id = sub.id, .update_interval_ms = rs.update_interval_ms,
                };
                ws.rule_sets.push_back(std::move(asset));
            }

            auto sit = std::ranges::find(ws.routing_schemes, sub.id, &WorkspaceRoutingScheme::source_subscription_id);
            WorkspaceRoutingScheme scheme{};
            if (sit != ws.routing_schemes.end()) {
                scheme.id = sit->id;
                scheme.name = sit->name;
            } else {
                std::unordered_set<std::string> used_rs;
                for (auto const& sc : ws.routing_schemes) used_rs.insert(sc.id);
                auto fresh = make_fresh_v2_id("rs_", used_rs);
                scheme.id = fresh ? *fresh : ("rs_" + sub.id);
                scheme.name = !sub.name.empty() ? sub.name : sub.id;
            }
            scheme.source_subscription_id = sub.id;
            auto raw_def = !doc.default_outbound_raw.empty() ? doc.default_outbound_raw : doc.default_outbound;
            if (raw_def.empty() && !doc.default_outbound_is_direct && !doc.default_outbound_is_block) {
                scheme.default_target = std::string(kCanonicalProxyGroupId);
            } else {
                scheme.default_target = resolve_ws_ref(
                    raw_def, doc.default_outbound, doc.default_outbound_is_direct,
                    doc.default_outbound_is_block, is_sb, raw_to_ref);
            }
            for (std::size_t ri = 0; ri < doc.rules.size(); ++ri) {
                auto mr = map_parsed_rule_to_v2(doc.rules[ri], ri, is_sb, raw_to_ref);
                if (!mr) {
                    res.diagnostics.push_back({"rule_unrepresentable", "r_sub_" + std::to_string(ri + 1), mr.error()});
                    return std::unexpected(mr.error());
                }
                scheme.rules.push_back(std::move(*mr));
            }
            if (sit != ws.routing_schemes.end()) *sit = std::move(scheme);
            else ws.routing_schemes.push_back(std::move(scheme));
            return {};
        }
    }

    auto refresh_workspace_subscription(
        std::string_view workspace_json,
        std::string_view subscription_payload,
        WorkspaceRefreshOptions const& opts) -> WorkspaceRefreshResult {
        WorkspaceRefreshResult res{};
        if (opts.subscription_id.empty()) { res.errors.push_back("subscription_id is required"); return res; }
        auto loaded = load_workspace_v2(workspace_json);
        if (!loaded) { res.errors.push_back(loaded.error()); return res; }
        auto ws = std::move(*loaded);

        auto sub_it = std::ranges::find(ws.subscriptions, opts.subscription_id, &WorkspaceSubscription::id);
        if (sub_it == ws.subscriptions.end()) {
            res.errors.push_back("subscription not found: " + opts.subscription_id);
            return res;
        }
        auto& sub = *sub_it;

        if (lower_ascii(sub.kind) == "full_config" && lower_ascii(sub.full_config_mode) == "raw_kdl") {
            if (auto ok = validate_untrusted_raw_kdl(subscription_payload); !ok) {
                res.errors.push_back("raw_kdl subscription rejected: " + ok.error());
                return res;
            }
            auto rit = std::ranges::find(ws.raw_configs, sub.id, &WorkspaceRawConfig::subscription_id);
            if (rit != ws.raw_configs.end()) {
                rit->kdl = std::string(subscription_payload);
                rit->untrusted = true;
            } else {
                std::unordered_set<std::string> used_raw;
                for (auto const& rc : ws.raw_configs) used_raw.insert(rc.id);
                auto fresh = make_fresh_v2_id("raw_", used_raw);
                if (!fresh) { res.errors.push_back(fresh.error()); return res; }
                ws.raw_configs.push_back({.id = std::move(*fresh), .name = !sub.name.empty() ? sub.name : sub.id,
                                          .subscription_id = sub.id, .untrusted = true, .kdl = std::string(subscription_payload)});
            }
            if (opts.now_ms > 0) { sub.updated_at_ms = opts.now_ms; ws.updated_at_ms = opts.now_ms; }
            ++ws.revision;
            auto encoded = glaze::write_json(ws);
            if (!encoded) { res.errors.push_back("failed to serialize workspace JSON"); return res; }
            res.ok = true;
            res.workspace_json = sanitize_json_payload(*encoded);
            return res;
        }

        auto parsed = parse_subscription(subscription_payload, opts.format, opts.allow_external_files);
        if (!parsed) { res.errors.push_back("fail-closed subscription parse error: " + parsed.error()); return res; }
        auto doc = std::move(*parsed);
        for (auto& w : doc.warnings) res.warnings.push_back(std::move(w));

        std::vector<rules::BoundedRegex> inc_re, exc_re;
        if (!sub.include_regex.empty()) {
            auto r = compile_filter_regex(sub.include_regex);
            if (!r) { res.errors.push_back("invalid subscription include_regex: " + r.error()); return res; }
            inc_re = std::move(*r);
        }
        if (!sub.exclude_regex.empty()) {
            auto r = compile_filter_regex(sub.exclude_regex);
            if (!r) { res.errors.push_back("invalid subscription exclude_regex: " + r.error()); return res; }
            exc_re = std::move(*r);
        }
        std::vector<ParsedProxy> filtered;
        filtered.reserve(doc.proxies.size());
        for (auto& p : doc.proxies) {
            auto matches = [&](auto const& re) { return (!p.display_name.empty() && re.search(p.display_name)) || re.search(p.tag); };
            if (!inc_re.empty() && !std::ranges::any_of(inc_re, matches)) continue;
            if (!exc_re.empty() && std::ranges::any_of(exc_re, matches)) continue;
            filtered.push_back(std::move(p));
        }
        if (filtered.empty()) {
            res.errors.push_back("fail-closed: subscription yielded 0 valid nodes; existing state preserved");
            return res;
        }

        std::vector<WorkspaceOutbound> kept_obs, old_sub_obs;
        std::unordered_set<std::string> used_ids, used_tags{"direct", "block", "proxy"};
        for (auto const& g : ws.groups) { used_ids.insert(g.id); used_tags.insert(g.tag); }
        for (auto& ob : ws.outbounds) {
            if (ob.subscription_id == sub.id && ob.kind == "protocol") old_sub_obs.push_back(std::move(ob));
            else { used_ids.insert(ob.id); used_tags.insert(ob.tag); kept_obs.push_back(std::move(ob)); }
        }

        std::vector<WorkspaceOutbound> incoming;
        std::vector<std::string> incoming_detour_raw;
        incoming.reserve(filtered.size());
        incoming_detour_raw.reserve(filtered.size());
        for (std::size_t i = 0; i < filtered.size(); ++i) {
            auto const& fp = filtered[i];
            WorkspaceOutbound ob{};
            ob.name = !fp.display_name.empty() ? fp.display_name : fp.tag;
            ob.subscription_id = sub.id;
            ob.kind = "protocol";
            ob.node = parsed_proxy_to_workspace_node(fp);
            ob.sort_order = static_cast<std::int32_t>(i);
            incoming.push_back(std::move(ob));
            incoming_detour_raw.push_back(!fp.detour_raw.empty() ? fp.detour_raw : fp.detour);
        }

        // Canonical 5-tier multi-pass identity matcher (Tiers 1-3 greedy, Tiers 4-5 strict 1:1 uniqueness)
        std::vector<bool> old_used(old_sub_obs.size(), false);
        std::vector<std::optional<std::size_t>> in_match(incoming.size());
        auto run_tier = [&](auto key_fn, bool unique_only) {
            std::unordered_map<std::string, std::vector<std::size_t>> old_buckets;
            std::unordered_map<std::string, std::size_t> in_counts;
            for (std::size_t oi = 0; oi < old_sub_obs.size(); ++oi)
                if (!old_used[oi]) if (auto k = key_fn(old_sub_obs[oi]); !k.empty()) old_buckets[std::move(k)].push_back(oi);
            if (unique_only)
                for (std::size_t ii = 0; ii < incoming.size(); ++ii)
                    if (!in_match[ii]) if (auto k = key_fn(incoming[ii]); !k.empty()) ++in_counts[std::move(k)];
            for (std::size_t ii = 0; ii < incoming.size(); ++ii) {
                if (in_match[ii]) continue;
                auto k = key_fn(incoming[ii]);
                if (k.empty() || (unique_only && in_counts[k] != 1)) continue;
                auto it = old_buckets.find(k);
                if (it == old_buckets.end()) continue;
                std::size_t avail = 0, first_oi = 0;
                for (std::size_t oi : it->second) if (!old_used[oi]) { if (avail == 0) first_oi = oi; ++avail; }
                if (avail == 0 || (unique_only && avail != 1)) continue;
                old_used[first_oi] = true;
                in_match[ii] = first_oi;
                ++res.matched_nodes;
            }
        };
        run_tier(tier1_key, false); run_tier(tier2_key, false); run_tier(tier3_key, false);
        run_tier(tier4_key, true);  run_tier(tier5_key, true);

        bool const is_sb_doc = (doc.detected_format == ProviderFormat::singbox_json);
        std::unordered_map<std::string, std::string> raw_name_to_id;
        for (auto const& alias : doc.direct_aliases) raw_name_to_id.try_emplace(alias, "direct");
        for (std::size_t ii = 0; ii < incoming.size(); ++ii) {
            bool has_explicit_detour = filtered[ii].detour_is_direct || !incoming_detour_raw[ii].empty();
            if (in_match[ii]) {
                auto const& old_ob = old_sub_obs[*in_match[ii]];
                incoming[ii].id = old_ob.id;
                incoming[ii].tag = old_ob.tag;
                incoming[ii].pinned = old_ob.pinned;
                if (!has_explicit_detour) incoming[ii].detour_target = old_ob.detour_target;
                used_ids.insert(incoming[ii].id);
                used_tags.insert(incoming[ii].tag);
            } else {
                auto fresh = make_fresh_v2_id("ob_", used_ids);
                if (!fresh) { res.errors.push_back(fresh.error()); return res; }
                incoming[ii].id = *fresh;
                incoming[ii].tag = *fresh;
                used_tags.insert(incoming[ii].tag);
                ++res.added_nodes;
            }
            if (!sub.default_detour_target.empty() && !has_explicit_detour && incoming[ii].detour_target.empty())
                incoming[ii].detour_target = sub.default_detour_target;
            if (!is_sb_doc || (incoming[ii].name != "direct" && incoming[ii].name != "block"))
                raw_name_to_id.try_emplace(incoming[ii].name, incoming[ii].id);
            if (!is_sb_doc || (filtered[ii].tag != "direct" && filtered[ii].tag != "block"))
                raw_name_to_id.try_emplace(filtered[ii].tag, incoming[ii].id);
        }
        for (std::size_t oi = 0; oi < old_sub_obs.size(); ++oi)
            if (!old_used[oi]) { ++res.removed_nodes; res.removed_outbound_ids.push_back(old_sub_obs[oi].id); }
        for (std::size_t ii = 0; ii < incoming.size(); ++ii) {
            if (filtered[ii].detour_is_direct) {
                incoming[ii].detour_target = "direct";
            } else if (!incoming_detour_raw[ii].empty()) {
                incoming[ii].detour_target = resolve_ws_ref(
                    incoming_detour_raw[ii], filtered[ii].detour, false, false, is_sb_doc, raw_name_to_id);
            }
            kept_obs.push_back(std::move(incoming[ii]));
        }
        ws.outbounds = std::move(kept_obs);

        if (lower_ascii(sub.kind) == "full_config" && lower_ascii(sub.full_config_mode) != "raw_kdl") {
            if (auto ok = import_full_config_graph(ws, sub, doc, raw_name_to_id, used_ids, used_tags,
                                                   opts.allow_external_files, res); !ok) {
                res.errors.push_back(ok.error());
                return res;
            }
        }

        ensure_canonical_proxy_group(ws);
        if (opts.userinfo) {
            if (opts.userinfo->upload) sub.usage.upload_bytes = static_cast<std::int64_t>(*opts.userinfo->upload);
            if (opts.userinfo->download) sub.usage.download_bytes = static_cast<std::int64_t>(*opts.userinfo->download);
            if (opts.userinfo->total) sub.usage.total_bytes = static_cast<std::int64_t>(*opts.userinfo->total);
            if (opts.userinfo->expire) sub.usage.expire_unix_sec = static_cast<std::int64_t>(*opts.userinfo->expire);
        }
        if (opts.now_ms > 0) { sub.updated_at_ms = opts.now_ms; ws.updated_at_ms = opts.now_ms; }
        ++ws.revision;

        reconcile_workspace_references(ws, res.diagnostics, res.warnings);
        for (auto const& d : res.diagnostics) {
            if (d.code == "empty_group") res.empty_group_ids.push_back(d.entity_id);
            else if (d.code == "detour_broken") res.broken_detour_ids.push_back(d.entity_id);
            else if (d.code == "rule_quarantined") res.quarantined_rule_ids.push_back(d.entity_id);
        }

        auto encoded = glaze::write_json(ws);
        if (!encoded) { res.errors.push_back("failed to serialize refreshed workspace JSON"); return res; }
        res.ok = true;
        res.workspace_json = sanitize_json_payload(*encoded);
        return res;
    }

    auto serialize_refresh_result_json(WorkspaceRefreshResult const& r) -> std::string {
        std::string out = "{\"ok\":";
        out += r.ok ? "true" : "false";
        out += ",\"matched_nodes\":"; out += std::to_string(r.matched_nodes);
        out += ",\"added_nodes\":"; out += std::to_string(r.added_nodes);
        out += ",\"removed_nodes\":"; out += std::to_string(r.removed_nodes);
        out += ",\"matched_groups\":"; out += std::to_string(r.matched_groups);
        out += ",\"added_groups\":"; out += std::to_string(r.added_groups);
        out += ",\"removed_groups\":"; out += std::to_string(r.removed_groups);
        out += ",\"removed_outbound_ids\":"; append_json_string_array(out, r.removed_outbound_ids);
        out += ",\"empty_group_ids\":"; append_json_string_array(out, r.empty_group_ids);
        out += ",\"broken_detour_ids\":"; append_json_string_array(out, r.broken_detour_ids);
        out += ",\"quarantined_rule_ids\":"; append_json_string_array(out, r.quarantined_rule_ids);
        out += ",\"diagnostics\":"; append_json_diagnostics(out, r.diagnostics);
        out += ",\"warnings\":"; append_json_string_array(out, r.warnings);
        out += ",\"errors\":"; append_json_string_array(out, r.errors);
        out += ",\"workspace_json\":"; out += json_quote(r.workspace_json);
        out += "}\n";
        return out;
    }
}
