// Portable nexus://share/v1/<base64url> Workspace v2 DAG bundle export & import.
module provider.workspace_compose;
import std;
import crypto;
import encoding.base64;
import encoding.hex;
import glaze;
import provider.kdl_escape;
import :detail;

namespace provider {
    using namespace ws_detail;

    namespace {
        constexpr std::string_view kSharePrefix = "nexus://share/v1/";
        // Only protocol records have schema-defined defaults. The envelope,
        // identities, group membership and roots stay explicit on the wire.
        constexpr auto share_options = glaze::opts_omit_defaults<WorkspaceNode, WorkspaceTls, WorkspaceTransport,
            WorkspaceMultiplex, WorkspaceNodeExtra, WorkspaceWireGuardPeer, WorkspaceOvpnPullFilter>{};
        constexpr std::size_t kMaxBundleBytes = 256u * 1024u;

        struct ShareBundleV2 {
            int schema_version = 2;
            std::string kind = "bundle";
            std::vector<WorkspaceOutbound> outbounds;
            std::vector<WorkspaceGroup> groups;
            std::vector<std::string> root_ids;
        };
        struct ShareBundleV2Read {
            int schema_version = 0;
            std::string kind;
            std::vector<WorkspaceOutbound> outbounds;
            std::vector<WorkspaceGroup> groups;
            std::vector<WorkspaceRawConfig> raw_configs;
            std::vector<std::string> root_ids;
        };

        auto decode_base64url_unpadded(std::string_view in) -> std::optional<std::string> {
            if (in.empty()) return std::nullopt;
            auto raw = encoding::decode_base64url(in, false);
            if (!raw) return std::nullopt;
            return std::string(reinterpret_cast<char const*>(raw->data()), raw->size());
        }

        auto check_v2_dag(
            std::unordered_map<std::string, WorkspaceOutbound*> const& ob_by_id,
            std::unordered_map<std::string, WorkspaceGroup*> const& grp_by_id,
            std::unordered_set<std::string> const& raw_ids,
            std::string const& id,
            std::unordered_set<std::string>& visiting,
            std::unordered_set<std::string>& visited,
            std::vector<std::string>* ob_order,
            std::vector<std::string>* grp_order) -> std::expected<void, std::string> {
            if (raw_ids.contains(id))
                return provider_error("raw_configs are forbidden in nexus:// share bundles: ", id);
            if (visited.contains(id)) return {};
            if (!visiting.insert(id).second)
                return provider_error("dependency cycle detected at: ", id);

            if (auto oit = ob_by_id.find(id); oit != ob_by_id.end()) {
                auto const& o = *oit->second;
                if (o.detour_broken) return provider_error("cannot share outbound with broken detour: ", id);
                auto k = lower_ascii(o.kind);
                if (k != "protocol" && k != "custom_kdl")
                    return std::unexpected("unsupported outbound kind '" + o.kind + "' on " + id);
                auto dt = trim(o.detour_target);
                if (!dt.empty() && lower_ascii(dt) != "direct") {
                    auto norm = normalize_target_ref(dt);
                    if (!ob_by_id.contains(norm))
                        return std::unexpected("outbound '" + id + "' detour_target must reference a leaf outbound in bundle: " + norm);
                    if (auto ok = check_v2_dag(ob_by_id, grp_by_id, raw_ids, norm, visiting, visited, ob_order, grp_order); !ok)
                        return ok;
                }
                visiting.erase(id);
                visited.insert(id);
                if (ob_order) ob_order->push_back(id);
                return {};
            }
            if (auto git = grp_by_id.find(id); git != grp_by_id.end()) {
                auto const& g = *git->second;
                for (auto const& m : g.static_members) {
                    auto norm = normalize_target_ref(m);
                    if (norm == "direct" || norm == "block") continue;
                    if (auto ok = check_v2_dag(ob_by_id, grp_by_id, raw_ids, norm, visiting, visited, ob_order, grp_order); !ok)
                        return ok;
                }
                visiting.erase(id);
                visited.insert(id);
                if (grp_order) grp_order->push_back(id);
                return {};
            }
            return provider_error("referenced target not found: ", id);
        }

        using IdMap = std::unordered_map<std::string, std::string>;

        // The graph walk has validated all mandatory edges before we move
        // anything. The optional selection may point outside the exported set.
        auto remap_outbound(WorkspaceOutbound& o, IdMap const& ids) -> void {
            o.id = ids.at(o.id);
            o.tag = o.id;
            o.subscription_id.clear();
            o.detour_broken = false;
            if (!o.detour_target.empty()) {
                auto norm = normalize_target_ref(o.detour_target);
                o.detour_target = norm.empty() || norm == "direct" ? std::move(norm) : ids.at(norm);
            }
        }

        auto remap_group(WorkspaceGroup& group, IdMap const& ids) -> void {
            group.id = ids.at(group.id);
            group.tag = group.id;
            group.subscription_id.clear();
            group.source_name.clear();
            for (auto& member : group.static_members) {
                auto norm = normalize_target_ref(member);
                member = (norm == "direct" || norm == "block") ? std::move(norm) : ids.at(norm);
            }
            if (!group.selected_target.empty()) {
                auto norm = normalize_target_ref(group.selected_target);
                if (norm == "direct" || norm == "block") group.selected_target = std::move(norm);
                else if (auto it = ids.find(norm); it != ids.end()) group.selected_target = it->second;
                else group.selected_target.clear();
            }
        }

        auto merge_v2_entities_into_workspace(
            Workspace& ws,
            std::vector<WorkspaceOutbound>& in_obs,
            std::vector<WorkspaceGroup>& in_grps,
            std::vector<std::string> const& root_ids,
            std::string_view target_sub_id,
            WorkspaceShareImportResult& res) -> bool {
            // Newly assigned IDs are also tags. Reject collisions with either
            // namespace and avoid building a separate write-only tag set.
            std::unordered_set<std::string> used{"direct", "block", "proxy", std::string(kCanonicalProxyGroupId)};
            for (auto const& o : ws.outbounds) { used.insert(o.id); used.insert(o.tag); }
            for (auto const& g : ws.groups) { used.insert(g.id); used.insert(g.tag); }

            IdMap remap;
            remap.reserve(in_obs.size() + in_grps.size());
            auto assign = [&](auto const& items, std::string_view prefix) {
                for (auto const& item : items) {
                    auto id = make_fresh_v2_id(prefix, used);
                    if (!id) { res.errors.push_back(id.error()); return false; }
                    remap.emplace(item.id, std::move(*id));
                }
                return true;
            };
            if (!assign(in_obs, "ob_") || !assign(in_grps, "grp_")) return false;

            // Resolve result order before changing any source IDs. Roots come first.
            std::unordered_set<std::string_view> seen;
            res.imported_ids.reserve(remap.size());
            auto remember = [&](std::string const& id) {
                if (auto it = remap.find(id); it != remap.end() && seen.insert(it->second).second)
                    res.imported_ids.push_back(it->second);
            };
            for (auto const& root : root_ids) remember(root);
            for (auto const& o : in_obs) remember(o.id);
            for (auto const& g : in_grps) remember(g.id);
            ws.outbounds.reserve(ws.outbounds.size() + in_obs.size());
            ws.groups.reserve(ws.groups.size() + in_grps.size());
            std::int32_t next_ob_order = static_cast<std::int32_t>(ws.outbounds.size());
            for (auto& o : in_obs) {
                remap_outbound(o, remap);
                if (o.name.empty()) o.name = o.id;
                o.sort_order = next_ob_order++;
                ws.outbounds.push_back(std::move(o));
            }
            std::int32_t next_grp_order = static_cast<std::int32_t>(ws.groups.size());
            for (auto& g : in_grps) {
                remap_group(g, remap);
                if (g.name.empty()) g.name = g.id;
                for (auto& f : g.filters) {
                    if (f.subscription_id == "self") {
                        if (!target_sub_id.empty()) f.subscription_id = std::string(target_sub_id);
                        else {
                            f.subscription_id.clear();
                            res.warnings.push_back("cleared filter subscription_id 'self' on imported group: no subscription_id provided");
                        }
                    } else if (!f.subscription_id.empty() && f.subscription_id != "*" && f.subscription_id != "manual") {
                        f.subscription_id.clear();
                        res.warnings.push_back("cleared non-self subscription_id on imported group filter");
                    }
                }
                g.sort_order = next_grp_order++;
                ws.groups.push_back(std::move(g));
            }

            return true;
        }
    }

    auto export_workspace_share(
        std::string_view workspace_json,
        std::vector<std::string> const& target_ids) -> WorkspaceShareExportResult {
        WorkspaceShareExportResult res{};
        if (target_ids.empty()) { res.errors.push_back("at least one --id is required for export-share"); return res; }
        auto loaded = load_workspace_v2(workspace_json);
        if (!loaded) { res.errors.push_back(loaded.error()); return res; }
        auto& ws = *loaded;

        std::unordered_map<std::string, WorkspaceOutbound*> ob_by_id;
        std::unordered_map<std::string, WorkspaceGroup*> grp_by_id;
        std::unordered_set<std::string> raw_ids;
        ob_by_id.reserve(ws.outbounds.size());
        grp_by_id.reserve(ws.groups.size());
        for (auto& o : ws.outbounds) if (!o.id.empty()) ob_by_id.emplace(o.id, &o);
        for (auto& g : ws.groups) if (!g.id.empty()) grp_by_id.emplace(g.id, &g);
        for (auto const& r : ws.raw_configs) if (!r.id.empty()) raw_ids.insert(r.id);

        std::unordered_set<std::string> visiting, visited;
        std::vector<std::string> ob_order, grp_order;
        for (auto const& id : target_ids) {
            if (auto ok = check_v2_dag(ob_by_id, grp_by_id, raw_ids,
                                       id, visiting, visited, &ob_order, &grp_order); !ok) {
                res.errors.push_back(ok.error());
                return res;
            }
        }

        IdMap remap;
        remap.reserve(ob_order.size() + grp_order.size());
        for (std::size_t i = 0; i < ob_order.size(); ++i) remap.emplace(ob_order[i], "o" + std::to_string(i + 1));
        for (std::size_t i = 0; i < grp_order.size(); ++i) remap.emplace(grp_order[i], "g" + std::to_string(i + 1));

        ShareBundleV2 bundle{};
        bundle.outbounds.reserve(ob_order.size());
        for (auto const& orig : ob_order) {
            auto& o = *ob_by_id.at(orig);
            remap_outbound(o, remap);
            bundle.outbounds.push_back(std::move(o));
        }
        bundle.groups.reserve(grp_order.size());
        for (auto const& orig : grp_order) {
            auto& g = *grp_by_id.at(orig);
            remap_group(g, remap);
            for (auto& f : g.filters) {
                if (!f.subscription_id.empty() && f.subscription_id != "*" && f.subscription_id != "manual")
                    f.subscription_id = "self";
            }
            bundle.groups.push_back(std::move(g));
        }
        std::unordered_set<std::string> seen_roots;
        for (auto const& id : target_ids) {
            auto const& mapped = remap.at(id);
            if (seen_roots.insert(mapped).second) bundle.root_ids.push_back(mapped);
        }

        auto encoded = glaze::write<share_options>(std::as_const(bundle));
        if (!encoded) { res.errors.push_back("failed to serialize share bundle JSON"); return res; }
        sanitize_json_payload(*encoded);
        if (encoded->size() > kMaxBundleBytes) { res.errors.push_back("share bundle exceeds 256 KiB limit"); return res; }
        auto bytes = std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(encoded->data()), encoded->size());
        res.uri = std::string(kSharePrefix) + encoding::encode_base64url(bytes, false);
        res.exported_count = bundle.outbounds.size() + bundle.groups.size();
        res.ok = true;
        return res;
    }

    auto import_workspace_share(
        std::string_view workspace_json,
        std::string_view share_uri,
        std::string_view target_subscription_id) -> WorkspaceShareImportResult {
        WorkspaceShareImportResult res{};
        auto loaded = load_workspace_v2(workspace_json);
        if (!loaded) { res.errors.push_back(loaded.error()); return res; }
        auto& ws = *loaded;

        auto uri = trim(share_uri);
        if (!uri.starts_with(kSharePrefix)) { res.errors.push_back("share URI must start with nexus://share/v1/"); return res; }
        auto payload_b64 = uri.substr(kSharePrefix.size());
        constexpr std::size_t kMaxB64Len = ((kMaxBundleBytes + 2u) / 3u) * 4u;
        if (payload_b64.empty() || payload_b64.size() > kMaxB64Len) {
            res.errors.push_back("share bundle payload is empty or exceeds 256 KiB limit"); return res;
        }
        auto decoded = decode_base64url_unpadded(payload_b64);
        if (!decoded) { res.errors.push_back("invalid base64url encoding in share URI"); return res; }
        if (decoded->size() > kMaxBundleBytes) { res.errors.push_back("decoded share bundle exceeds 256 KiB limit"); return res; }
        if (!is_valid_utf8(*decoded)) { res.errors.push_back("share bundle is not valid UTF-8"); return res; }

        ShareBundleV2Read b2{};
        if (auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(b2, *decoded)) {
            res.errors.push_back("invalid v2 share bundle JSON: " + format_json_error(
                static_cast<std::uint32_t>(err.ec), err.count, err.custom_error_message, *decoded));
            return res;
        }
        if (b2.kind != "bundle" || b2.schema_version != 2) {
            res.errors.push_back("invalid share bundle schema_version or kind (only schema_version 2 is supported)");
            return res;
        }
        if (!b2.raw_configs.empty()) {
            res.errors.push_back("raw_configs are forbidden in nexus:// share bundles"); return res;
        }
        if (b2.outbounds.empty() && b2.groups.empty()) {
            res.errors.push_back("v2 share bundle contains no outbounds or groups"); return res;
        }
        std::unordered_map<std::string, WorkspaceOutbound*> ob_by_id;
        std::unordered_map<std::string, WorkspaceGroup*> grp_by_id;
        std::unordered_set<std::string> all_ids;
        ob_by_id.reserve(b2.outbounds.size());
        grp_by_id.reserve(b2.groups.size());
        all_ids.reserve(b2.outbounds.size() + b2.groups.size());
        for (auto& o : b2.outbounds) {
            if (o.id.empty() || o.id == "direct" || o.id == "block" || !all_ids.insert(o.id).second) {
                res.errors.push_back("v2 share bundle has missing or duplicate outbound id"); return res;
            }
            if (o.kind == "custom_kdl" || !o.custom_kdl.empty()) {
                if (auto ok = validate_untrusted_raw_kdl(o.custom_kdl); !ok) {
                    res.errors.push_back("v2 share bundle outbound '" + o.id + "': " + ok.error());
                    return res;
                }
            } else {
                // Sandbox structured protocol outbounds against host filesystem paths & kernel TUN injection.
                if (!o.node.extra.ts_state_dir.empty() || o.node.extra.endpoint_system ||
                    !o.node.extra.endpoint_interface_name.empty()) {
                    res.errors.push_back("v2 share bundle outbound '" + o.id +
                        "': sandbox rejected host state-dir or system TUN endpoint option");
                    return res;
                }
            }
            ob_by_id.emplace(o.id, &o);
        }
        for (auto& g : b2.groups) {
            if (g.id.empty() || g.id == "direct" || g.id == "block" || !all_ids.insert(g.id).second) {
                res.errors.push_back("v2 share bundle has missing or duplicate group id"); return res;
            }
            grp_by_id.emplace(g.id, &g);
        }
        std::unordered_set<std::string> visiting, visited, empty_raw;
        for (auto const& o : b2.outbounds)
            if (auto ok = check_v2_dag(ob_by_id, grp_by_id, empty_raw, o.id, visiting, visited, nullptr, nullptr); !ok) {
                res.errors.push_back(ok.error()); return res;
            }
        for (auto const& g : b2.groups)
            if (auto ok = check_v2_dag(ob_by_id, grp_by_id, empty_raw, g.id, visiting, visited, nullptr, nullptr); !ok) {
                res.errors.push_back(ok.error()); return res;
            }
        if (!merge_v2_entities_into_workspace(ws, b2.outbounds, b2.groups, b2.root_ids, target_subscription_id, res))
            return res;

        ws.schema_version = 2;
        if (ws.groups.empty() && !ws.outbounds.empty()) ensure_canonical_proxy_group(ws);
        auto out_json = encode_workspace(ws);
        if (!out_json) { res.errors.push_back("failed to serialize updated workspace.json"); return res; }
        sanitize_json_payload(*out_json);
        res.workspace_json = std::move(*out_json);
        res.ok = true;
        return res;
    }

    auto serialize_share_export_result_json(WorkspaceShareExportResult const& r) -> std::string {
        std::string out = "{\"ok\":";
        out += r.ok ? "true" : "false";
        out += ",\"uri\":"; out += json_quote(r.uri);
        out += ",\"exported_count\":"; out += std::to_string(r.exported_count);
        out += ",\"warnings\":"; append_json_string_array(out, r.warnings);
        out += ",\"errors\":"; append_json_string_array(out, r.errors);
        out += "}\n";
        return out;
    }

    auto serialize_share_import_result_json(WorkspaceShareImportResult const& r) -> std::string {
        std::string out = "{\"ok\":";
        out += r.ok ? "true" : "false";
        out += ",\"imported_ids\":"; append_json_string_array(out, r.imported_ids);
        out += ",\"warnings\":"; append_json_string_array(out, r.warnings);
        out += ",\"errors\":"; append_json_string_array(out, r.errors);
        out += ",\"workspace_json\":"; out += json_quote(r.workspace_json);
        out += "}\n";
        return out;
    }
}
