// Canonical Core 5-tier identity-preserving subscription matcher & full_config importer.
module provider.workspace_compose;
import std;
import provider;
import provider.kdl_escape;
import provider.types;
import rules.regex;
import :detail;

namespace provider {
    using namespace ws_detail;

    namespace {
        enum class Tier { exact, credentials, named_transport, endpoint, named_protocol };

        // Preserve the original field order, ASCII folding and separators.
        // Write all five keys into one reusable buffer, without format arguments
        // or temporary lowercased copies of the node's strings.
        auto identity_key(std::string& key, WorkspaceOutbound const& o, Tier tier) -> void {
            auto const& n = o.node;
            key.clear();
            auto folded = [&](std::string_view s) {
                auto const start = key.size();
                key.resize_and_overwrite(start + s.size(), [&](char* out, std::size_t) noexcept {
                    for (std::size_t i = 0; i < s.size(); ++i) {
                        char const c = s[i];
                        out[start + i] = c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
                    }
                    return start + s.size();
                });
            };
            auto field = [&](std::string_view s) { key.push_back('|'); key.append(s); };
            auto lower_field = [&](std::string_view s) { key.push_back('|'); folded(s); };
            if (tier == Tier::named_protocol) {
                auto name = trim(o.name);
                if (!name.empty()) { folded(n.protocol); field(name); }
                return;
            }
            folded(n.protocol);
            lower_field(n.server);
            char port[std::numeric_limits<decltype(n.port)>::digits10 + 1];
            auto end = std::to_chars(port, port + sizeof(port), n.port).ptr;
            field(std::string_view(port, static_cast<std::size_t>(end - port)));
            if (tier == Tier::endpoint) return;
            if (tier != Tier::named_transport) {
                field(n.username); field(n.password); lower_field(n.method);
                field(n.flow); field(n.encryption); lower_field(n.tls.sni);
                field(n.tls.reality_public_key); field(n.tls.reality_mldsa65_verify);
            }
            lower_field(n.transport.type);
            if (tier != Tier::named_transport) { field(n.transport.path); field(n.transport.service_name); }
            if (tier != Tier::credentials) field(o.name);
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
            std::unordered_set<std::string_view> exit_tags;
            for (auto const& view : doc.tailscale_exits) exit_tags.insert(view.tag);
            for (auto const& ds : doc.dns_servers) if (exit_tags.contains(ds.detour))
                return provider_error("workspace DNS is managed separately; import this Tailscale DNS detour as full KDL");
            std::vector<WorkspaceGroup> kept_groups, old_sub_groups;
            for (auto& g : ws.groups) {
                if (g.subscription_id == sub.id) old_sub_groups.push_back(std::move(g));
                else kept_groups.push_back(std::move(g));
            }
            std::vector<bool> grp_used(old_sub_groups.size(), false);
            std::vector<WorkspaceGroup> new_groups;
            std::unordered_map<std::string, std::string> raw_to_ref = raw_name_to_id;
            for (auto const& pg : doc.groups) {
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
            if (is_sb && doc.default_outbound.empty())
                return std::unexpected("cannot import the first outbound selected by the implicit sing-box default");
            auto raw_def = !doc.default_outbound_raw.empty() ? doc.default_outbound_raw : doc.default_outbound;
            if (raw_def.empty() && !doc.default_outbound_is_direct && !doc.default_outbound_is_block) {
                scheme.default_target = std::string(kCanonicalProxyGroupId);
            } else {
                scheme.default_target = resolve_ws_ref(
                    raw_def, doc.default_outbound, doc.default_outbound_is_direct,
                    doc.default_outbound_is_block, is_sb, raw_to_ref);
                if (is_sb && !doc.default_outbound_is_direct && !doc.default_outbound_is_block &&
                    !raw_to_ref.contains(raw_def) && !raw_to_ref.contains(doc.default_outbound))
                    return std::unexpected("missing selected sing-box default outbound after filtering");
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
            auto encoded = encode_workspace(ws);
            if (!encoded) { res.errors.push_back("failed to serialize workspace JSON"); return res; }
            res.ok = true;
            sanitize_json_payload(*encoded);
            res.workspace_json = std::move(*encoded);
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
        std::vector<ParsedProxy const*> filtered;
        filtered.reserve(doc.proxies.size());
        auto include = [&](auto const& p) {
            auto matches = [&](auto const& re) { return (!p.display_name.empty() && re.search(p.display_name)) || re.search(p.tag); };
            return (inc_re.empty() || std::ranges::any_of(inc_re, matches)) && !std::ranges::any_of(exc_re, matches);
        };
        for (auto const& p : doc.proxies) if (include(p)) filtered.push_back(&p);
        if (filtered.empty()) {
            res.errors.push_back("fail-closed: subscription yielded 0 valid nodes; existing state preserved");
            return res;
        }

        constexpr std::string_view exit_prefix = R"(reference "{{tag}}" endpoint="{{detour}}" exit-node=)";
        auto is_old_exit = [&](WorkspaceOutbound const& ob) {
            return ob.subscription_id == sub.id && ob.kind == "custom_kdl" && ob.custom_kdl.starts_with(exit_prefix);
        };
        std::map<std::pair<std::string_view, std::string_view>, WorkspaceOutbound const*> old_exits;
        std::vector<WorkspaceOutbound const*> old_sub_obs;
        std::unordered_set<std::string> used_ids, used_tags{"direct", "block", "proxy"};
        for (auto const& g : ws.groups) { used_ids.insert(g.id); used_tags.insert(g.tag); }
        for (auto const& ob : ws.outbounds) {
            if (ob.subscription_id == sub.id && ob.kind == "protocol") old_sub_obs.push_back(&ob);
            else if (is_old_exit(ob)) {
                if (!old_exits.emplace(std::pair{std::string_view(ob.detour_target), std::string_view(ob.custom_kdl)}, &ob).second) {
                    res.errors.push_back("duplicate Tailscale exit in workspace");
                    return res;
                }
            } else { used_ids.insert(ob.id); used_tags.insert(ob.tag); }
        }

        // Build the final storage once. Old subscription nodes stay in ws until
        // matching finishes; only the retained nodes are moved into the result.
        std::vector<WorkspaceOutbound> kept_obs;
        kept_obs.reserve(ws.outbounds.size() - old_sub_obs.size() - old_exits.size() + filtered.size() + doc.tailscale_exits.size());
        for (auto& ob : ws.outbounds)
            if ((ob.subscription_id != sub.id || ob.kind != "protocol") && !is_old_exit(ob)) kept_obs.push_back(std::move(ob));
        for (std::size_t i = 0; i < filtered.size(); ++i) {
            auto const& fp = *filtered[i];
            auto& ob = kept_obs.emplace_back();
            ob.name = !fp.display_name.empty() ? fp.display_name : fp.tag;
            ob.subscription_id = sub.id;
            ob.node = parsed_proxy_to_workspace_node(fp);
            ob.sort_order = static_cast<std::int32_t>(i);
        }
        auto incoming = std::span(kept_obs).last(filtered.size());

        // Each bucket chains old indices in their original order. Greedy
        // matching pops in O(1). The last two tiers require uniqueness on
        // both sides, so defer their matches until every incoming key is seen.
        constexpr auto none = std::numeric_limits<std::size_t>::max();
        struct Bucket { std::size_t first = none, candidate = none; bool ambiguous = false; };
        std::vector<bool> old_used(old_sub_obs.size(), false);
        std::vector<std::size_t> next(old_sub_obs.size(), none);
        std::vector<std::optional<std::size_t>> in_match(incoming.size());
        std::string key;
        auto match = [&](std::size_t ii, std::size_t oi) {
            old_used[oi] = true;
            in_match[ii] = oi;
            ++res.matched_nodes;
        };
        for (auto tier : {Tier::exact, Tier::credentials, Tier::named_transport, Tier::endpoint, Tier::named_protocol}) {
            if (res.matched_nodes == incoming.size() || res.matched_nodes == old_sub_obs.size()) break;
            bool const unique = tier == Tier::endpoint || tier == Tier::named_protocol;
            std::unordered_map<std::string, Bucket> buckets;
            buckets.reserve(old_sub_obs.size() - res.matched_nodes);
            for (std::size_t oi = old_sub_obs.size(); oi-- > 0;) {
                if (old_used[oi]) continue;
                identity_key(key, *old_sub_obs[oi], tier);
                if (key.empty()) continue;
                auto& bucket = buckets[key];
                next[oi] = std::exchange(bucket.first, oi);
            }
            for (std::size_t ii = 0; ii < incoming.size(); ++ii) {
                if (in_match[ii]) continue;
                identity_key(key, incoming[ii], tier);
                auto it = buckets.find(key);
                if (it == buckets.end()) continue;
                auto& bucket = it->second;
                if (unique) {
                    if (bucket.candidate != none) bucket.ambiguous = true;
                    bucket.candidate = ii;
                } else if (bucket.first != none) {
                    match(ii, bucket.first);
                    bucket.first = next[bucket.first];
                }
            }
            if (unique) {
                for (auto const& [_, bucket] : buckets)
                    if (!bucket.ambiguous && bucket.candidate != none && next[bucket.first] == none)
                        match(bucket.candidate, bucket.first);
            }
        }

        bool const is_sb_doc = (doc.detected_format == ProviderFormat::singbox_json);
        std::unordered_map<std::string, std::string> raw_name_to_id;
        std::unordered_map<std::string_view, std::string_view> exit_parents;
        for (auto const& alias : doc.direct_aliases) raw_name_to_id.try_emplace(alias, "direct");
        for (std::size_t ii = 0; ii < incoming.size(); ++ii) {
            auto const& fp = *filtered[ii];
            bool const has_explicit_detour = fp.detour_is_direct || !fp.detour_raw.empty() || !fp.detour.empty();
            if (in_match[ii]) {
                auto const& old_ob = *old_sub_obs[*in_match[ii]];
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
            if (!doc.tailscale_exits.empty() && fp.protocol == ProxyProtocol::tailscale)
                exit_parents.emplace(fp.tag, incoming[ii].id);
            if (!is_sb_doc || (incoming[ii].name != "direct" && incoming[ii].name != "block"))
                raw_name_to_id.try_emplace(incoming[ii].name, incoming[ii].id);
            if (!is_sb_doc || (fp.tag != "direct" && fp.tag != "block"))
                raw_name_to_id.try_emplace(fp.tag, incoming[ii].id);
        }
        // A reference is owned by its endpoint ID, never by its display label or group order.
        for (auto const& view : doc.tailscale_exits) {
            if (!include(view)) {
                res.errors.push_back("filtered out a referenced Tailscale exit: " + view.display_name);
                return res;
            }
            auto parent = exit_parents.find(view.endpoint_tag);
            if (parent == exit_parents.end()) {
                res.errors.push_back("missing Tailscale endpoint for " + view.display_name);
                return res;
            }
            auto& ob = kept_obs.emplace_back();
            ob.kind = "custom_kdl";
            ob.subscription_id = sub.id;
            ob.name = view.display_name;
            ob.sort_order = static_cast<std::int32_t>(kept_obs.size() - 1);
            ob.detour_target = parent->second;
            ob.custom_kdl = std::string(exit_prefix) + kdl_quote_v2(view.exit_node);
            if (auto old = old_exits.find({ob.detour_target, ob.custom_kdl}); old != old_exits.end()) {
                ob.id = old->second->id;
                ob.tag = old->second->tag;
                ob.pinned = old->second->pinned;
                old_exits.erase(old);
                used_ids.insert(ob.id);
                ++res.matched_nodes;
            } else {
                auto fresh = make_fresh_v2_id("ob_", used_ids);
                if (!fresh) { res.errors.push_back(fresh.error()); return res; }
                ob.id = ob.tag = *fresh;
                ++res.added_nodes;
            }
            used_tags.insert(ob.tag);
            if (!raw_name_to_id.emplace(view.display_name, ob.id).second || !raw_name_to_id.emplace(view.tag, ob.id).second) {
                res.errors.push_back("ambiguous Tailscale exit tag: " + view.tag);
                return res;
            }
        }
        for (auto const& [_, ob] : old_exits) { ++res.removed_nodes; res.removed_outbound_ids.push_back(ob->id); }
        for (std::size_t oi = 0; oi < old_sub_obs.size(); ++oi)
            if (!old_used[oi]) { ++res.removed_nodes; res.removed_outbound_ids.push_back(old_sub_obs[oi]->id); }
        for (std::size_t ii = 0; ii < incoming.size(); ++ii) {
            auto const& fp = *filtered[ii];
            if (fp.detour_is_direct) {
                incoming[ii].detour_target = "direct";
            } else if (!fp.detour_raw.empty() || !fp.detour.empty()) {
                incoming[ii].detour_target = resolve_ws_ref(
                    fp.detour_raw.empty() ? fp.detour : fp.detour_raw, fp.detour, false, false, is_sb_doc, raw_name_to_id);
            }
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

        auto encoded = encode_workspace(ws);
        if (!encoded) { res.errors.push_back("failed to serialize refreshed workspace JSON"); return res; }
        res.ok = true;
        sanitize_json_payload(*encoded);
        res.workspace_json = std::move(*encoded);
        return res;
    }
}
