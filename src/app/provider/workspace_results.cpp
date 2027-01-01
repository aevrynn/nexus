// Workspace composition and subscription result JSON.
module provider.workspace_compose;
import std;
import :detail;

namespace provider {
    using namespace ws_detail;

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
        if (r.android_tailscale_endpoint) out += ",\"android_tailscale_endpoint\":true";
        out += ",\"kdl\":"; out += json_quote(r.kdl);
        out += "}\n";
        return out;
    }
}
