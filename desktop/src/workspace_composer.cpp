module desktop.workspace_composer;

import std;
import desktop.desktop_host_config;
import desktop.mini_json;
import desktop.os;
import desktop.workspace_json;
import desktop.workspace_models;
import desktop.workspace_store;

namespace desktop {
    auto resolve_live_switch_tag(WorkspaceDocument const& doc, std::string_view target_id_or_tag) -> std::string {
        if (target_id_or_tag.empty() || is_raw_config_mode(doc)) return {};
        if (auto const* ob = find_outbound(doc, target_id_or_tag)) {
            return ob->tag.empty() ? make_outbound_tag(ob->id) : ob->tag;
        }
        if (auto const* g = find_group(doc, target_id_or_tag)) {
            return g->tag.empty() ? make_group_tag(g->id) : g->tag;
        }
        if (target_id_or_tag == "direct" || target_id_or_tag == "block" || target_id_or_tag == "--auto") {
            return std::string(target_id_or_tag);
        }
        return {};
    }

    auto parse_workspace_compose_json(std::string_view json_text) -> WorkspaceComposeResult {
        WorkspaceComposeResult res{};
        auto parsed = json_parse(json_text);
        if (!parsed || !parsed->is_object()) {
            res.errors.push_back(parsed ? "compose JSON root must be object" : ("invalid compose JSON: " + parsed.error()));
            return res;
        }
        auto const& obj = std::get<JsonObject>(parsed->data);
        res.ok = json_get_bool(obj, "ok", false);
        res.active_tag = json_get_string(obj, "active_tag");
        res.selector_tag = json_get_string(obj, "selector_tag", "proxy");
        res.selector_members = json_get_string_vec(obj, "selector_members");
        res.emitted_outbound_tags = json_get_string_vec(obj, "emitted_outbound_tags");
        res.omitted_group_ids = json_get_string_vec(obj, "omitted_group_ids");
        res.quarantined_rule_ids = json_get_string_vec(obj, "quarantined_rule_ids");
        res.warnings = json_get_string_vec(obj, "warnings");
        res.errors = json_get_string_vec(obj, "errors");
        res.secret_files = json_get_string_vec(obj, "secret_files");
        res.kdl = json_get_string(obj, "kdl");
        if (!res.ok && res.errors.empty()) res.errors.push_back("workspace compose returned ok=false");
        return res;
    }

    auto parse_workspace_refresh_json(std::string_view json_text) -> WorkspaceRefreshResult {
        WorkspaceRefreshResult res{};
        auto parsed = json_parse(json_text);
        if (!parsed || !parsed->is_object()) {
            res.errors.push_back(parsed ? "refresh JSON root must be object" : ("invalid refresh JSON: " + parsed.error()));
            return res;
        }
        auto const& obj = std::get<JsonObject>(parsed->data);
        res.ok = json_get_bool(obj, "ok", false);
        res.matched_nodes = json_get_i64(obj, "matched_nodes", 0);
        res.added_nodes = json_get_i64(obj, "added_nodes", 0);
        res.removed_nodes = json_get_i64(obj, "removed_nodes", 0);
        res.matched_groups = json_get_i64(obj, "matched_groups", 0);
        res.added_groups = json_get_i64(obj, "added_groups", 0);
        res.removed_groups = json_get_i64(obj, "removed_groups", 0);
        res.removed_outbound_ids = json_get_string_vec(obj, "removed_outbound_ids");
        res.empty_group_ids = json_get_string_vec(obj, "empty_group_ids");
        res.broken_detour_ids = json_get_string_vec(obj, "broken_detour_ids");
        res.quarantined_rule_ids = json_get_string_vec(obj, "quarantined_rule_ids");
        res.warnings = json_get_string_vec(obj, "warnings");
        res.errors = json_get_string_vec(obj, "errors");
        res.workspace_json = json_get_string(obj, "workspace_json");
        if (!res.ok && res.errors.empty()) res.errors.push_back("refresh-subscription returned ok=false");
        return res;
    }

    auto decide_live_group_switch(
        bool core_running,
        std::string_view running_selector_tag,
        std::span<std::string const> running_selector_members,
        std::string_view target_tag) -> LiveSwitchDecision {
        LiveSwitchDecision d{};
        if (!core_running || target_tag.empty() || running_selector_tag.empty()) return d;
        if (target_tag == "--auto") {
            d.can_live_switch = true;
            d.selector_tag = std::string(running_selector_tag);
            d.target_tag = "--auto";
            return d;
        }
        for (auto const& m : running_selector_members) {
            if (m == target_tag) {
                d.can_live_switch = true;
                d.selector_tag = std::string(running_selector_tag);
                d.target_tag = std::string(target_tag);
                return d;
            }
        }
        return d;
    }

    auto build_workspace_compose_argv(
        std::filesystem::path const& core_binary,
        std::filesystem::path const& workspace_file,
        std::filesystem::path const& host_file,
        std::filesystem::path const& secrets_dir,
        std::string_view active_target_id,
        std::filesystem::path const& emit_kdl_file,
        bool gc_secrets,
        std::span<std::string const> previous_secrets) -> std::vector<std::string> {
        if (core_binary.empty() || workspace_file.empty() || host_file.empty() || secrets_dir.empty()) return {};
        std::vector<std::string> argv{
            os::path_to_utf8(core_binary), "workspace", "compose",
            "--workspace", os::path_to_utf8(workspace_file),
            "--host", os::path_to_utf8(host_file),
            "--secrets-dir", os::path_to_utf8(secrets_dir),
        };
        if (!active_target_id.empty()) { argv.push_back("--active"); argv.emplace_back(active_target_id); }
        if (!emit_kdl_file.empty()) { argv.push_back("--emit-kdl"); argv.push_back(os::path_to_utf8(emit_kdl_file)); }
        if (gc_secrets) argv.push_back("--gc-secrets");
        for (auto const& p : previous_secrets) {
            if (!p.empty()) { argv.push_back("--previous-secret"); argv.push_back(p); }
        }
        argv.push_back("--json-result");
        return argv;
    }

    auto compose_workspace_via_core(
        std::filesystem::path const& core_binary,
        std::filesystem::path const& workspace_file,
        std::filesystem::path const& host_file,
        std::filesystem::path const& secrets_dir,
        std::string_view active_target_id,
        std::filesystem::path const& emit_kdl_file,
        bool gc_secrets,
        std::span<std::string const> previous_secrets) -> WorkspaceComposeResult {
        WorkspaceComposeResult err{};
        std::error_code ec;
        if (!std::filesystem::is_regular_file(core_binary, ec)) {
            err.errors.push_back("Core binary missing");
            return err;
        }
        auto argv = build_workspace_compose_argv(
            core_binary, workspace_file, host_file, secrets_dir, active_target_id, emit_kdl_file, gc_secrets, previous_secrets);
        if (argv.empty()) { err.errors.push_back("missing compose arguments"); return err; }
        auto [launched, code, output] = os::run_workspace_command(argv);
        if (!launched) { err.errors.push_back(output); return err; }
        if (output.empty()) { err.errors.push_back(std::format("workspace compose no output (exit {})", code)); return err; }
        auto res = parse_workspace_compose_json(output);
        if (code != 0) {
            res.ok = false;
            if (res.errors.empty()) res.errors.push_back(std::format("workspace compose failed (exit {})", code));
        }
        return res;
    }

    auto compose_raw_kdl_override_via_core(
        std::filesystem::path const& core_binary,
        std::filesystem::path const& raw_kdl_file,
        std::filesystem::path const& host_file,
        std::filesystem::path const& secrets_dir,
        std::filesystem::path const& workspace_file,
        bool untrusted,
        bool override_dns,
        std::filesystem::path const& emit_kdl_file) -> WorkspaceComposeResult {
        WorkspaceComposeResult err{};
        std::error_code ec;
        if (!std::filesystem::is_regular_file(core_binary, ec)) { err.errors.push_back("Core binary missing"); return err; }
        if (raw_kdl_file.empty() || host_file.empty()) { err.errors.push_back("missing raw-kdl override arguments"); return err; }
        std::vector<std::string> argv{
            os::path_to_utf8(core_binary), "workspace", "compose",
            "--host-override",
            "--raw-kdl", os::path_to_utf8(raw_kdl_file),
            "--host", os::path_to_utf8(host_file),
        };
        if (!secrets_dir.empty()) { argv.push_back("--secrets-dir"); argv.push_back(os::path_to_utf8(secrets_dir)); }
        if (!workspace_file.empty()) { argv.push_back("--workspace"); argv.push_back(os::path_to_utf8(workspace_file)); }
        if (untrusted) argv.push_back("--untrusted");
        if (override_dns) argv.push_back("--override-dns");
        if (!emit_kdl_file.empty()) { argv.push_back("--emit-kdl"); argv.push_back(os::path_to_utf8(emit_kdl_file)); }
        argv.push_back("--json-result");
        auto [launched, code, output] = os::run_workspace_command(argv);
        if (!launched) { err.errors.push_back(output); return err; }
        if (output.empty()) { err.errors.push_back(std::format("raw compose no output (exit {})", code)); return err; }
        auto res = parse_workspace_compose_json(output);
        if (code != 0) {
            res.ok = false;
            if (res.errors.empty()) res.errors.push_back(std::format("raw compose failed (exit {})", code));
        }
        return res;
    }

    auto build_workspace_refresh_argv(
        std::filesystem::path const& core_binary,
        std::filesystem::path const& workspace_file,
        std::string_view subscription_id,
        std::filesystem::path const& payload_file,
        std::string_view format,
        std::int64_t now_ms,
        std::filesystem::path const& out_workspace_file) -> std::vector<std::string> {
        if (core_binary.empty() || workspace_file.empty() || subscription_id.empty() || payload_file.empty()) return {};
        std::vector<std::string> argv{
            os::path_to_utf8(core_binary), "workspace", "refresh-subscription",
            "--workspace", os::path_to_utf8(workspace_file),
            "--subscription-id", std::string(subscription_id),
            "--payload", os::path_to_utf8(payload_file),
        };
        if (!format.empty()) { argv.push_back("--format"); argv.emplace_back(format); }
        if (now_ms > 0) { argv.push_back("--now-ms"); argv.push_back(std::to_string(now_ms)); }
        if (!out_workspace_file.empty()) {
            argv.push_back("--out-workspace");
            argv.push_back(os::path_to_utf8(out_workspace_file));
        }
        argv.push_back("--json-result");
        return argv;
    }

    auto refresh_subscription_via_core(
        std::filesystem::path const& core_binary,
        std::filesystem::path const& workspace_file,
        std::string_view subscription_id,
        std::filesystem::path const& payload_file,
        std::string_view format,
        std::int64_t now_ms,
        std::filesystem::path const& out_workspace_file) -> WorkspaceRefreshResult {
        WorkspaceRefreshResult err{};
        std::error_code ec;
        if (!std::filesystem::is_regular_file(core_binary, ec)) { err.errors.push_back("Core binary missing"); return err; }
        auto argv = build_workspace_refresh_argv(
            core_binary, workspace_file, subscription_id, payload_file, format, now_ms, out_workspace_file);
        if (argv.empty()) { err.errors.push_back("missing refresh-subscription arguments"); return err; }
        auto [launched, code, output] = os::run_workspace_command(argv);
        if (!launched) { err.errors.push_back(output); return err; }
        if (output.empty()) { err.errors.push_back(std::format("refresh-subscription no output (exit {})", code)); return err; }
        auto res = parse_workspace_refresh_json(output);
        if (code != 0) {
            res.ok = false;
            if (res.errors.empty()) res.errors.push_back(std::format("refresh-subscription failed (exit {})", code));
        }
        return res;
    }

    auto build_convert_ovpn_argv(
        std::filesystem::path const& core_binary,
        std::filesystem::path const& ovpn_file,
        std::filesystem::path const& secrets_dir,
        bool emit_nodes_json) -> std::vector<std::string> {
        if (core_binary.empty() || ovpn_file.empty()) return {};
        std::vector<std::string> argv{
            os::path_to_utf8(core_binary), "convert-config",
            "--from", "ovpn",
        };
        if (emit_nodes_json) argv.push_back("--emit-nodes-json");
        if (!secrets_dir.empty()) {
            argv.push_back("--secrets-dir");
            argv.push_back(os::path_to_utf8(secrets_dir));
        }
        argv.push_back(os::path_to_utf8(ovpn_file));
        return argv;
    }

    auto parse_convert_ovpn_nodes_json(std::string_view json_text) -> OvpnConvertResult {
        OvpnConvertResult res{};
        auto parsed = json_parse(json_text);
        if (!parsed || !parsed->is_object()) {
            res.errors.push_back(parsed ? "convert-config JSON root must be object"
                                        : ("invalid convert-config JSON: " + parsed.error()));
            return res;
        }
        auto const& root = std::get<JsonObject>(parsed->data);
        res.warnings = json_get_string_vec(root, "warnings");
        res.errors = json_get_string_vec(root, "errors");
        auto const* arr = json_find(root, "nodes");
        if (!arr || !arr->is_array()) {
            if (res.errors.empty()) res.errors.push_back("convert-config JSON missing nodes[]");
            return res;
        }
        for (auto const& elem : std::get<JsonArray>(arr->data)) {
            if (!elem.is_object()) continue;
            auto const& o = std::get<JsonObject>(elem.data);
            OvpnConvertedNode item{};
            item.tag = json_get_string(o, "tag");
            item.protocol = json_get_string(o, "protocol", "openvpn-client");
            item.host = json_get_string(o, "host");
            item.port = json_get_i64(o, "port", 1194);
            item.secret_files = json_get_string_vec(o, "secret_files");
            if (item.secret_files.empty()) {
                if (auto sf = json_get_string(o, "secret_file"); !sf.empty()) item.secret_files.push_back(std::move(sf));
            }
            item.kdl = json_get_string(o, "kdl");
            if (auto const* nv = json_find(o, "node"); nv && nv->is_object()) {
                item.node = ws_codec::node_from_json(std::get<JsonObject>(nv->data));
            }
            if (!item.kdl.empty() || item.node.has_value() || !item.host.empty()) {
                res.nodes.push_back(std::move(item));
            }
        }
        res.ok = !res.nodes.empty() && res.errors.empty();
        if (!res.ok && res.errors.empty()) res.errors.push_back("convert-config produced no OpenVPN endpoints");
        return res;
    }

    auto convert_ovpn_via_core(
        std::filesystem::path const& core_binary,
        std::filesystem::path const& ovpn_file,
        std::filesystem::path const& secrets_dir) -> OvpnConvertResult {
        OvpnConvertResult err{};
        std::error_code ec;
        if (!std::filesystem::is_regular_file(core_binary, ec)) {
            err.errors.push_back("Core binary missing");
            return err;
        }
        auto argv = build_convert_ovpn_argv(core_binary, ovpn_file, secrets_dir, true);
        if (argv.empty()) { err.errors.push_back("missing convert-config arguments"); return err; }
        auto [launched, code, output] = os::run_workspace_command(argv);
        if (!launched) { err.errors.push_back(output); return err; }
        if (output.empty()) {
            err.errors.push_back(std::format("convert-config produced no output (exit {})", code));
            return err;
        }
        auto res = parse_convert_ovpn_nodes_json(output);
        if (code != 0) {
            res.ok = false;
            if (res.errors.empty()) res.errors.push_back(std::format("convert-config failed (exit {})", code));
        }
        return res;
    }
}
