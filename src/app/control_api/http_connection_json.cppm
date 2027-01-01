// JSON writers for HTTP connection, endpoint and group snapshots.
export module control_api.http_connection_json;

import std;
import control_api.types;
import encoding.json;

export namespace control_api::http_detail {
    auto append_json_number(std::string& out, std::string_view prefix, std::uint64_t n) -> void {
        char digits[std::numeric_limits<std::uint64_t>::digits10 + 1];
        auto end = std::to_chars(std::begin(digits), std::end(digits), n).ptr;
        out.append(prefix).append(digits, end);
    }

    auto append_json_text(std::string& out, std::string_view prefix, std::string_view text) -> void {
        out.append(prefix);
        encoding::append_json_quote(out, text);
    }

    auto append_optional_text(std::string& out, std::string_view prefix, std::string_view text) -> void {
        if (!text.empty()) append_json_text(out, prefix, text);
    }

    auto append_string_array_json(std::string& out, std::span<std::string const> items) -> void {
        out.push_back('[');
        for (std::size_t i = 0; i < items.size(); ++i) {
            if (i) out.push_back(',');
            encoding::append_json_quote(out, items[i]);
        }
        out.push_back(']');
    }

    auto render_string_array_json(std::span<std::string const> items) -> std::string {
        std::string out;
        append_string_array_json(out, items);
        return out;
    }

    auto append_connection_object(std::string& out, control_api::ConnectionMetric const& c) -> void {
        append_json_number(out, "{\"id\":\"", c.id);
        append_json_number(out, "\",\"listener\":", c.listener);
        append_json_text(out, ",\"protocol\":", c.protocol);
        append_json_text(out, ",\"path\":", c.path);
        append_json_number(out, ",\"destination_port\":", c.destination_port);
        append_json_number(out, ",\"upload_bytes\":\"", c.upload_bytes);
        append_json_number(out, "\",\"download_bytes\":\"", c.download_bytes);
        append_json_number(out, "\",\"direct_upload_bytes\":\"", c.direct_upload_bytes);
        append_json_number(out, "\",\"direct_download_bytes\":\"", c.direct_download_bytes);
        append_json_number(out, "\",\"proxy_upload_bytes\":\"", c.proxy_upload_bytes);
        append_json_number(out, "\",\"proxy_download_bytes\":\"", c.proxy_download_bytes);
        append_json_number(out, "\",\"duration_ms\":", c.duration_ms);
        out += c.can_close ? ",\"can_close\":true" : ",\"can_close\":false";
        if (c.upload_only) out += ",\"upload_only\":true";
        append_optional_text(out, ",\"inbound\":", c.inbound);
        append_optional_text(out, ",\"source\":", c.source);
        append_optional_text(out, ",\"target\":", c.target);
        append_optional_text(out, ",\"outbound\":", c.outbound);
        append_optional_text(out, ",\"outbound_display_name\":", c.outbound_display_name);
        append_optional_text(out, ",\"route_mode\":", c.route_mode);
        append_optional_text(out, ",\"route_rule\":", c.route_rule);
        append_optional_text(out, ",\"process_path\":", c.process_path);
        if (c.source_uid) append_json_number(out, ",\"source_uid\":", *c.source_uid);
        out.push_back('}');
    }

    inline constexpr std::size_t kMaxConnectionsPerPage = 4096;

    auto render_connections_json(control_api::ControlSnapshot const& snap, std::optional<std::uint64_t> cursor = std::nullopt,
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
        append_json_number(out, "],\"total_active\":", snap.connections.size());
        if (emitted && emitted < rows.size()) {
            append_json_number(out, ",\"next_cursor\":\"", rows[emitted - 1]->id);
            out.push_back('"');
        }
        out += "}\n";
        return out;
    }

    auto render_connection_detail_json(control_api::ConnectionMetric const& c) -> std::string {
        std::string out;
        out.reserve(512);
        append_connection_object(out, c);
        out.push_back('\n');
        return out;
    }

    auto append_endpoints_array_json(std::string& out, std::span<EndpointStatusMetric const> items) -> void {
        out.push_back('[');
        for (std::size_t i = 0; i < items.size(); ++i) {
            if (i) out.push_back(',');
            auto const& e = items[i];
            append_json_text(out, "{\"name\":", e.name);
            append_json_text(out, ",\"type\":", e.type);
            append_json_text(out, ",\"state\":", e.state);
            out += e.system ? ",\"system\":true" : ",\"system\":false";
            append_optional_text(out, ",\"display_name\":", e.display_name);
            append_optional_text(out, ",\"role\":", e.role);
            append_optional_text(out, ",\"interface_name\":", e.interface_name);
            if (e.latency_ms) append_json_number(out, ",\"latency_ms\":", *e.latency_ms);
            if (!e.actions.empty()) {
                out += ",\"actions\":";
                append_string_array_json(out, e.actions);
            }
            if (!e.exits.empty()) {
                out += ",\"exits\":";
                append_string_array_json(out, e.exits);
                append_optional_text(out, ",\"selected_exit\":", e.selected_exit);
            }
            if (e.pending) out += ",\"pending\":true";
            if (e.network_revision) append_json_number(out, ",\"network_revision\":", *e.network_revision);
            if (e.peers) append_json_number(out, ",\"peers\":", *e.peers);
            if (auto const& paths = e.paths) {
                out += ",\"paths\":{";
                append_json_number(out, "\"generation\":", paths->generation);
                append_json_number(out, ",\"direct\":", paths->direct);
                append_json_number(out, ",\"peer_relay\":", paths->peer_relay);
                append_json_number(out, ",\"infrastructure_relay\":", paths->infrastructure_relay);
                append_json_number(out, ",\"unavailable\":", paths->unavailable);
                out.push_back('}');
            }
            if (!e.addresses.empty()) {
                out += ",\"addresses\":";
                append_string_array_json(out, e.addresses);
            }
            append_optional_text(out, ",\"detail\":", e.detail);
            if (e.needs_login) out += ",\"needs_login\":true";
            append_optional_text(out, ",\"auth_url\":", e.auth_url);
            out.push_back('}');
        }
        out.push_back(']');
    }

    auto render_endpoints_json(ControlSnapshot const& snap) -> std::string {
        std::string out;
        append_json_text(out, "{\"instance\":", snap.instance);
        append_json_number(out, ",\"control_generation\":\"", snap.control_generation);
        out += "\",\"endpoints\":";
        append_endpoints_array_json(out, snap.endpoints);
        out += "}\n";
        return out;
    }

    auto render_outbounds_response_json(ControlSnapshot const& snap) -> std::string {
        std::string out = "{\"groups\":[";
        for (std::size_t i = 0; i < snap.groups.size(); ++i) {
            if (i) out.push_back(',');
            auto const& g = snap.groups[i];
            append_json_text(out, "{\"name\":", g.name);
            append_json_text(out, ",\"mode\":", g.mode);
            append_json_text(out, ",\"selected\":", g.selected);
            out += g.manual_override ? ",\"override\":true" : ",\"override\":false";
            append_optional_text(out, ",\"display_name\":", g.display_name);
            append_optional_text(out, ",\"selected_display_name\":", g.selected_display_name);
            if (!g.selected_udp.empty() && g.selected_udp != g.selected) {
                append_json_text(out, ",\"selected_udp\":", g.selected_udp);
                append_optional_text(out, ",\"selected_udp_display_name\":", g.selected_udp_display_name);
            }
            out += ",\"members\":[";
            for (std::size_t j = 0; j < g.members.size(); ++j) {
                if (j) out.push_back(',');
                auto const& m = g.members[j];
                append_json_text(out, "{\"name\":", m.name);
                append_json_text(out, ",\"state\":", m.state);
                append_optional_text(out, ",\"display_name\":", m.display_name);
                append_optional_text(out, ",\"type\":", m.type);
                append_optional_text(out, ",\"protocol\":", m.protocol);
                append_optional_text(out, ",\"kind\":", m.kind);
                if (m.version) {
                    out += ",\"version\":";
                    out += std::to_string(*m.version);
                }
                if (m.system) out += *m.system ? ",\"system\":true" : ",\"system\":false";
                append_optional_text(out, ",\"interface_name\":", m.interface_name);
                if (m.latency_ms) append_json_number(out, ",\"latency_ms\":", *m.latency_ms);
                if (m.ewma_ms) append_json_number(out, ",\"ewma_ms\":", *m.ewma_ms);
                if (m.last_status) append_json_number(out, ",\"last_status\":", *m.last_status);
                if (m.breaker_open) out += ",\"breaker_open\":true";
                out.push_back('}');
            }
            out += "]}";
        }
        out.push_back(']');
        if (!snap.endpoints.empty()) {
            out += ",\"endpoints\":";
            append_endpoints_array_json(out, snap.endpoints);
        }
        out += "}\n";
        return out;
    }
}
