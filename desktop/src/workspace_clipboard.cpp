module desktop.workspace_edit;

import std;
import desktop.share_link;
import desktop.ui_actions;
import desktop.workspace_models;
import desktop.workspace_store;

namespace desktop_ui_helpers {
    auto build_outbound_from_share_uri(
        std::string_view uri_sv,
        std::string_view sub_id,
        std::size_t current_count) -> std::expected<desktop::OutboundItem, std::string> {
        auto parsed = desktop::parse_share_link(trim_ascii_ws(uri_sv));
        if (!parsed) return std::unexpected(parsed.error());
        desktop::OutboundItem item{};
        item.subscription_id = sub_id.empty() ? "manual" : std::string(sub_id);
        item.kind = "protocol";
        populate_outbound_from_parsed_share_link(item, *parsed);
        item.name = parsed->tag.empty() ? (parsed->host.empty() ? ("Node-" + std::to_string(current_count + 1)) : parsed->host) : parsed->tag;
        item.id = "ob-" + desktop::sanitize_workspace_id(item.name);
        item.tag = desktop::make_outbound_tag(item.id);
        return item;
    }

    auto prepare_clipboard_import(std::string_view text, std::size_t current_count) -> ClipboardImport {
        using Kind = ClipboardImport::Kind;
        auto sv = trim_ascii_ws(text);
        if (sv.empty()) return {};
        if (sv.starts_with("nexus://")) return {Kind::bundle, std::string(sv), {}};
        if (desktop::looks_like_ovpn_config(sv)) return {Kind::ovpn, std::string(sv), {}};
        if (sv.starts_with("https://") || sv.starts_with("http://"))
            return {Kind::subscription, std::string(sv), {}};
        ClipboardImport result{Kind::links, {}, {}};
        for (auto const& line : decode_subscription_lines(sv)) {
            auto item = build_outbound_from_share_uri(line, "manual", current_count + result.outbounds.size());
            if (item) result.outbounds.push_back(std::move(*item));
            else {
                if (!result.skipped) result.first_error = std::move(item.error());
                ++result.skipped;
            }
        }
        return result;
    }

    auto append_share_outbounds(desktop::WorkspaceDocument& doc, std::vector<desktop::OutboundItem> items) -> void {
        if (items.empty()) return;
        // Read the current workspace only at commit time. Reserve before taking
        // views so appending even short IDs cannot invalidate the index.
        auto& outbounds = doc.outbounds;
        auto total = outbounds.size() + items.size();
        outbounds.reserve(total);
        std::unordered_set<std::string_view> ids;
        ids.reserve(total);
        for (auto const& item : outbounds) ids.emplace(item.id);
        std::unordered_map<std::string, std::size_t> next_suffix;
        for (auto& item : items) {
            if (ids.contains(item.id)) {
                auto it = next_suffix.try_emplace(item.id, 2).first;
                do {
                    item.id = it->first + "-" + std::to_string(it->second++);
                } while (ids.contains(item.id));
                item.tag = desktop::make_outbound_tag(item.id);
            }
            outbounds.push_back(std::move(item));
            ids.emplace(outbounds.back().id);
        }
    }
}
