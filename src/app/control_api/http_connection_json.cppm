export module control_api.http_connection_json;

import std;
import control_api.types;
import encoding.json;

export namespace control_api::http_detail {
    inline auto append_connection_object(std::string& out, control_api::ConnectionMetric const& c) -> void {
        auto number = [&](std::string_view prefix, std::uint64_t n) {
            char digits[std::numeric_limits<std::uint64_t>::digits10 + 1];
            auto end = std::to_chars(std::begin(digits), std::end(digits), n).ptr;
            out.append(prefix).append(digits, end);
        };
        auto optional_text = [&](std::string_view prefix, std::string_view text) {
            if (text.empty()) return;
            out.append(prefix);
            encoding::append_json_quote(out, text);
        };
        number("{\"id\":\"", c.id);
        number("\",\"listener\":", c.listener);
        out += ",\"protocol\":";
        encoding::append_json_quote(out, c.protocol);
        out += ",\"path\":";
        encoding::append_json_quote(out, c.path);
        number(",\"destination_port\":", c.destination_port);
        number(",\"upload_bytes\":\"", c.upload_bytes);
        number("\",\"download_bytes\":\"", c.download_bytes);
        number("\",\"direct_upload_bytes\":\"", c.direct_upload_bytes);
        number("\",\"direct_download_bytes\":\"", c.direct_download_bytes);
        number("\",\"proxy_upload_bytes\":\"", c.proxy_upload_bytes);
        number("\",\"proxy_download_bytes\":\"", c.proxy_download_bytes);
        number("\",\"duration_ms\":", c.duration_ms);
        out += c.can_close ? ",\"can_close\":true" : ",\"can_close\":false";
        optional_text(",\"inbound\":", c.inbound);
        optional_text(",\"source\":", c.source);
        optional_text(",\"target\":", c.target);
        optional_text(",\"outbound\":", c.outbound);
        optional_text(",\"outbound_display_name\":", c.outbound_display_name);
        optional_text(",\"route_mode\":", c.route_mode);
        optional_text(",\"route_rule\":", c.route_rule);
        optional_text(",\"process_path\":", c.process_path);
        if (c.source_uid) number(",\"source_uid\":", *c.source_uid);
        out.push_back('}');
    }

    inline constexpr std::size_t kMaxConnectionsPerPage = 4096;

    inline auto render_connections_json(control_api::ControlSnapshot const& snap, std::optional<std::uint64_t> cursor = std::nullopt,
        std::optional<std::size_t> limit = std::nullopt, std::size_t max_page = kMaxConnectionsPerPage) -> std::string {
        auto const max_count = max_page == 0 ? limit.value_or(std::numeric_limits<std::size_t>::max())
            : std::clamp<std::size_t>(limit.value_or(max_page), 1, max_page);
        bool const bounded = max_page > 0 && max_page <= kMaxConnectionsPerPage;
        std::vector<control_api::ConnectionMetric const*> rows;
        rows.reserve(snap.connections.size());
        for (auto const& c : snap.connections) if (!cursor || c.id > *cursor) rows.push_back(&c);

        auto const count = std::min(max_count, rows.size());
        auto by_id = [](auto const* row) { return row->id; };
        if (count < rows.size()) {
            std::ranges::nth_element(rows, rows.begin() + count, {}, by_id);
            std::ranges::sort(rows.begin(), rows.begin() + count, {}, by_id);
        } else if (cursor || bounded) {
            std::ranges::sort(rows, {}, by_id);
        }

        std::string out;
        out.reserve(96 + std::min(count, kMaxConnectionsPerPage) * 512);
        out += "{\"connections\":[";
        std::size_t emitted = 0;
        for (; emitted < count; ++emitted) {
            auto const before = out.size();
            if (emitted) out.push_back(',');
            append_connection_object(out, *rows[emitted]);
            // Preserve the existing 14 MiB budget (excluding the last separator).
            if (bounded && emitted && out.size() > 14u * 1024u * 1024u + 1) {
                out.resize(before);
                break;
            }
        }
        std::format_to(std::back_inserter(out), "],\"total_active\":{}", snap.connections.size());
        if (emitted && emitted < rows.size())
            std::format_to(std::back_inserter(out), ",\"next_cursor\":\"{}\"", rows[emitted - 1]->id);
        out += "}\n";
        return out;
    }

    inline auto render_connection_detail_json(control_api::ConnectionMetric const& c) -> std::string {
        std::string out;
        out.reserve(512);
        append_connection_object(out, c);
        out.push_back('\n');
        return out;
    }
}
