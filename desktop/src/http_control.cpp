module desktop.http_control;

import std;
import desktop.os;
import desktop.mini_json;

namespace desktop {
    namespace {
        auto parse_u64(std::string_view token) noexcept -> std::uint64_t {
            std::uint64_t value = 0;
            auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), value);
            return ec == std::errc{} ? value : 0;
        }

        auto has_header_forbidden(std::string_view sv, bool forbid_space) noexcept -> bool {
            for (unsigned char c : sv) {
                if (c == '\r' || c == '\n' || c == '\0' || c < 0x20 || c == 0x7F) return true;
                if (forbid_space && (c == ' ' || c == '\t')) return true;
            }
            return false;
        }

        inline auto json_to_u64(JsonValue const* v) noexcept -> std::optional<std::uint64_t> {
            if (!v) return std::nullopt;
            if (v->is_u64()) return std::get<std::uint64_t>(v->data);
            if (v->is_i64()) {
                auto n = std::get<std::int64_t>(v->data);
                return n >= 0 ? std::optional<std::uint64_t>(static_cast<std::uint64_t>(n)) : std::nullopt;
            }
            if (v->is_string()) {
                auto const& s = std::get<std::string>(v->data);
                std::uint64_t out = 0;
                auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), out);
                if (ec == std::errc{} && ptr == s.data() + s.size()) return out;
            }
            return std::nullopt;
        }

        inline auto parse_component_health(JsonObject const& obj) -> ComponentHealthSnapshot {
            ComponentHealthSnapshot c{};
            c.state = json_get_string(obj, "state");
            c.healthy = json_get_bool(obj, "healthy", true);
            c.count = json_to_u64(json_find(obj, "count")).value_or(0);
            c.detail = json_get_string(obj, "detail");
            return c;
        }

        inline auto parse_metrics(JsonObject const& obj) -> std::optional<MetricsSnapshot> {
            MetricsSnapshot out{};
            bool any = false;
            if (auto v = json_to_u64(json_find(obj, "control_generation"))) { out.control_generation = *v; any = true; }
            if (auto v = json_to_u64(json_find(obj, "active_sessions"))) { out.active_sessions = *v; any = true; }
            if (auto v = json_to_u64(json_find(obj, "upload_bytes_total"))) { out.upload_bytes = *v; any = true; }
            if (auto v = json_to_u64(json_find(obj, "download_bytes_total"))) { out.download_bytes = *v; any = true; }
            if (json_find(obj, "restart_required") != nullptr) {
                out.restart_required = json_get_bool(obj, "restart_required", false);
                out.has_runtime_health = true;
                any = true;
            }
            if (auto const* reasons = json_find(obj, "restart_reasons"); reasons && reasons->is_array()) {
                out.restart_reasons = json_get_string_vec(obj, "restart_reasons");
                out.has_runtime_health = true;
                any = true;
            }
            if (auto const* comps = json_find(obj, "components"); comps && comps->is_object()) {
                auto const& cobj = std::get<JsonObject>(comps->data);
                if (auto const* l = json_find(cobj, "listeners"); l && l->is_object())
                    out.components.listeners = parse_component_health(std::get<JsonObject>(l->data));
                if (auto const* d = json_find(cobj, "dns"); d && d->is_object())
                    out.components.dns = parse_component_health(std::get<JsonObject>(d->data));
                if (auto const* t = json_find(cobj, "tun"); t && t->is_object())
                    out.components.tun = parse_component_health(std::get<JsonObject>(t->data));
                if (auto const* ep = json_find(cobj, "endpoints"); ep && ep->is_object())
                    out.components.endpoints = parse_component_health(std::get<JsonObject>(ep->data));
                out.components.has_components = true;
                out.has_runtime_health = true;
                any = true;
            }
            return any ? std::optional<MetricsSnapshot>(std::move(out)) : std::nullopt;
        }

        auto parse_one_connection(JsonObject const& obj) -> ActiveConnectionSnapshot {
            ActiveConnectionSnapshot c{};
            c.id = json_to_u64(json_find(obj, "id")).value_or(0);
            c.listener = static_cast<std::uint32_t>(json_get_i64(obj, "listener"));
            c.inbound = json_get_string(obj, "inbound");
            c.protocol = json_get_string(obj, "protocol");
            c.path = json_get_string(obj, "path");
            c.source = json_get_string(obj, "source");
            c.target = json_get_string(obj, "target");
            c.outbound = json_get_string(obj, "outbound");
            c.outbound_display_name = json_get_string(obj, "outbound_display_name");
            c.route_mode = json_get_string(obj, "route_mode");
            c.route_rule = json_get_string(obj, "route_rule");
            c.process_path = json_get_string(obj, "process_path");
            c.source_uid = json_get_i64(obj, "source_uid", -1);
            c.destination_port = static_cast<std::uint16_t>(json_get_i64(obj, "destination_port", 0));
            c.duration_ms = json_to_u64(json_find(obj, "duration_ms")).value_or(0);
            c.upload_bytes = json_to_u64(json_find(obj, "upload_bytes")).value_or(0);
            c.download_bytes = json_to_u64(json_find(obj, "download_bytes")).value_or(0);
            c.can_close = json_get_bool(obj, "can_close");
            return c;
        }

        auto parse_one_log(JsonObject const& obj) -> LogEntrySnapshot {
            LogEntrySnapshot e{};
            e.seq = json_to_u64(json_find(obj, "seq")).value_or(0);
            e.level = json_get_string(obj, "level");
            e.domain = json_get_string(obj, "domain");
            auto ev_code = json_get_i64(obj, "event", 0);
            e.event_code = static_cast<std::uint32_t>(std::max<std::int64_t>(0, ev_code));
            e.message = json_get_string(obj, "message");
            return e;
        }

        template<class T>
        auto parse_rows(JsonObject const& obj, std::string_view key, T (*parse)(JsonObject const&)) -> std::vector<T> {
            std::vector<T> rows;
            auto const* field = json_find(obj, key);
            if (!field || !field->is_array()) return rows;
            auto const& items = std::get<JsonArray>(field->data);
            rows.reserve(items.size());
            for (auto const& item : items) {
                if (item.is_object()) rows.push_back(parse(std::get<JsonObject>(item.data)));
            }
            return rows;
        }
    }

    auto parse_openmetrics_summary(std::string_view text) -> MetricsSnapshot {
        MetricsSnapshot out{};
        while (!text.empty()) {
            auto nl = text.find('\n');
            auto line = nl == std::string_view::npos ? text : text.substr(0, nl);
            text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            if (line.empty() || line.front() == '#') continue;
            auto brace_end = line.find('}');
            auto search_from = brace_end == std::string_view::npos ? 0u : brace_end + 1u;
            auto sp = line.find(' ', search_from);
            if (sp == std::string_view::npos) continue;
            auto metric = line.substr(0, sp);
            auto rest = line.substr(sp + 1);
            while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) rest.remove_prefix(1);
            auto val_end = rest.find_first_of(" \t");
            auto val = parse_u64(val_end == std::string_view::npos ? rest : rest.substr(0, val_end));
            if (metric == "nexus_control_generation") out.control_generation = val;
            else if (metric.starts_with("nexus_active_sessions")) out.active_sessions += val;
            else if (metric.starts_with("nexus_traffic_upload_bytes_total")) out.upload_bytes += val;
            else if (metric.starts_with("nexus_traffic_download_bytes_total")) out.download_bytes += val;
        }
        return out;
    }

    auto parse_connections_json(std::string_view json) -> std::vector<ActiveConnectionSnapshot> {
        auto parsed = json_parse(json);
        if (!parsed || !parsed->is_object()) return {};
        return parse_rows(std::get<JsonObject>(parsed->data), "connections", parse_one_connection);
    }

    auto parse_connection_detail_json(std::string_view json) -> std::optional<ActiveConnectionSnapshot> {
        auto parsed = json_parse(json);
        if (!parsed || !parsed->is_object()) return std::nullopt;
        auto row = parse_one_connection(std::get<JsonObject>(parsed->data));
        if (!row.id) return std::nullopt;
        return row;
    }

    auto parse_logs_json(std::string_view json) -> LogsSnapshot {
        auto parsed = json_parse(json);
        if (!parsed || !parsed->is_object()) return {};
        auto const& obj = std::get<JsonObject>(parsed->data);
        return {json_to_u64(json_find(obj, "latest_seq")).value_or(0),
                json_to_u64(json_find(obj, "evicted")).value_or(0),
                parse_rows(obj, "entries", parse_one_log)};
    }

    auto parse_status_metrics_json(std::string_view json) -> std::optional<MetricsSnapshot> {
        auto parsed = json_parse(json);
        if (!parsed || !parsed->is_object()) return std::nullopt;
        return parse_metrics(std::get<JsonObject>(parsed->data));
    }

    auto parse_ws_envelope_json(std::string_view json) -> std::optional<WsEvent> {
        auto parsed = json_parse(json);
        if (!parsed || !parsed->is_object()) return std::nullopt;
        auto const& obj = std::get<JsonObject>(parsed->data);
        WsEvent event{};
        event.type = json_get_string(obj, "type");
        if (event.type.empty()) return std::nullopt;
        auto const* data = json_find(obj, "data");
        if (!data || !data->is_object()) return event;
        auto const& body = std::get<JsonObject>(data->data);
        if (event.type == "connections") {
            event.data = parse_rows(body, "connections", parse_one_connection);
        } else if (event.type == "metrics") {
            if (auto metrics = parse_metrics(body)) event.data = std::move(*metrics);
        } else if (event.type == "log") {
            auto row = parse_one_log(body);
            if (!row.level.empty() || !row.message.empty()) event.data = std::move(row);
        }
        return event;
    }

    auto HttpControlClient::request(this HttpControlClient const& self,
                                    std::string_view method,
                                    std::string_view path,
                                    std::string_view body,
                                    std::optional<std::chrono::milliseconds> timeout_override) -> HttpReply {
        std::string host;
        std::uint16_t port = 0;
        std::string bearer_token;
        struct WipeStr { std::string& s; ~WipeStr() { for (volatile char& ch : s) ch = 0; } };
        WipeStr wipe_token{bearer_token};
        std::chrono::milliseconds base_timeout{2000};
        {
            std::scoped_lock lk(self.mu_);
            host = self.host_;
            port = self.port_;
            bearer_token = self.bearer_token_;
            base_timeout = self.timeout_;
        }
        auto const eff_timeout = timeout_override.value_or(base_timeout);
        if (host.empty() || port == 0 || method.empty() || path.empty() || path.front() != '/' ||
            has_header_forbidden(method, true) || has_header_forbidden(path, true) ||
            has_header_forbidden(host, true) || has_header_forbidden(bearer_token, false)) {
            return {false, 0, "invalid HTTP control request"};
        }
        std::string host_hdr = (host.contains(':') && !host.starts_with('['))
            ? std::format("[{}]:{}", host, port)
            : std::format("{}:{}", host, port);
        std::string req = std::format(
            "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            method, path, host_hdr);
        WipeStr wipe_req{req};
        if (!bearer_token.empty()) {
            req += std::format("Authorization: Bearer {}\r\n", bearer_token);
        }
        if (!body.empty()) {
            req += std::format("Content-Type: application/json\r\nContent-Length: {}\r\n", body.size());
        }
        req += "\r\n";
        req += body;

        auto stream = os::TcpStream::connect(host, port, eff_timeout, "failed to resolve control host", "connect failed");
        if (!stream) return {false, 0, stream.error()};
        if (!stream->send_all(req)) return {false, 0, "send failed"};

        std::string raw;
        char buf[4096];
        for (;;) {
            auto n = stream->recv_some(buf);
            if (n == 0) break;
            if (n < 0) return {false, 0, "recv failed"};
            if (raw.size() + static_cast<std::size_t>(n) > 8u * 1024u * 1024u) {
                return {false, 0, "HTTP reply exceeds 8 MiB limit"};
            }
            raw.append(buf, static_cast<std::size_t>(n));
        }
        stream->close();

        auto sep = raw.find("\r\n\r\n");
        if (sep == std::string::npos) return {false, 0, "malformed HTTP response"};
        auto status_line = std::string_view(raw).substr(0, raw.find("\r\n"));
        auto sp1 = status_line.find(' ');
        if (sp1 == std::string_view::npos) return {false, 0, "malformed HTTP status line"};
        int code = 0;
        auto code_sv = status_line.substr(sp1 + 1);
        std::from_chars(code_sv.data(), code_sv.data() + code_sv.size(), code);
        auto resp_body = raw.substr(sep + 4);
        return {code >= 200 && code < 300, code, std::move(resp_body)};
    }
}
