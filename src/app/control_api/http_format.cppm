// Private HTTP/JSON formatting & parsing helpers for control_api HTTP server.
export module control_api.http_format;
import std;
import relay.tun_tcp_resets;
import control_api.types;
import net.connect_stage;
export import control_api.http_connection_json;
import encoding.hex;
import encoding.json;

export namespace control_api::http_detail {
    template<class... Args>
    inline auto format_response(std::format_string<Args...> fmt, Args&&... args) -> std::string {
        return std::vformat(fmt.get(), std::make_format_args(args...));
    }

    inline auto json_escape(std::string_view in) -> std::string { return encoding::json_quote(in); }

    inline auto skip_json_ws(std::string_view body, std::size_t& pos) noexcept -> void {
        while (pos < body.size() && (body[pos] == ' ' || body[pos] == '\t' || body[pos] == '\r' || body[pos] == '\n'))
            ++pos;
    }

    inline auto wire_kv(std::string_view line, std::string_view key) noexcept -> std::string_view {
        std::size_t pos = 0;
        while (pos < line.size()) {
            auto sp = line.find(' ', pos);
            auto tok = sp == std::string_view::npos ? line.substr(pos) : line.substr(pos, sp - pos);
            if (tok.size() > key.size() && tok.starts_with(key) && tok[key.size()] == '=')
                return tok.substr(key.size() + 1);
            if (sp == std::string_view::npos) break;
            pos = sp + 1;
        }
        return {};
    }

    [[gnu::noinline, clang::minsize]] auto parse_json_string_at(std::string_view body, std::size_t& pos, std::string* out) -> bool {
        skip_json_ws(body, pos);
        if (pos >= body.size() || body[pos] != '"') return false;
        ++pos;
        if (out) out->clear();
        auto append = [out](char c) { if (out) out->push_back(c); };
        while (pos < body.size()) {
            unsigned char uc = static_cast<unsigned char>(body[pos++]);
            if (uc == '"') return true;
            if (uc < 0x20) return false;
            if (uc != '\\') { append(static_cast<char>(uc)); continue; }
            if (pos >= body.size()) return false;
            char e = body[pos++];
            switch (e) {
            case '"': case '\\': case '/': append(e); break;
            case 'b': append('\b'); break;
            case 'f': append('\f'); break;
            case 'n': append('\n'); break;
            case 'r': append('\r'); break;
            case 't': append('\t'); break;
            case 'u': {
                if (pos + 4 > body.size()) return false;
                unsigned cp = 0;
                auto [end, ec] = std::from_chars(body.data() + pos, body.data() + pos + 4, cp, 16);
                if (ec != std::errc{} || end != body.data() + pos + 4) return false;
                pos += 4;
                if (cp >= 0xd800 && cp <= 0xdbff && pos + 6 <= body.size() && body[pos] == '\\' && body[pos + 1] == 'u') {
                    unsigned lo = 0;
                    auto [e2, ec2] = std::from_chars(body.data() + pos + 2, body.data() + pos + 6, lo, 16);
                    if (ec2 == std::errc{} && e2 == body.data() + pos + 6 && lo >= 0xdc00 && lo <= 0xdfff) {
                        cp = 0x10000u + (((cp - 0xd800u) << 10) | (lo - 0xdc00u));
                        pos += 6;
                    }
                }
                if (!out) break;
                if (cp < 0x80) out->push_back(static_cast<char>(cp));
                else if (cp < 0x800) { out->push_back(static_cast<char>(0xc0 | (cp >> 6))); out->push_back(static_cast<char>(0x80 | (cp & 0x3f))); }
                else if (cp < 0x10000) { out->push_back(static_cast<char>(0xe0 | (cp >> 12))); out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f))); out->push_back(static_cast<char>(0x80 | (cp & 0x3f))); }
                else { out->push_back(static_cast<char>(0xf0 | (cp >> 18))); out->push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3f))); out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f))); out->push_back(static_cast<char>(0x80 | (cp & 0x3f))); }
                break;
            }
            default: return false;
            }
        }
        return false;
    }

    inline auto parse_json_string_at(std::string_view body, std::size_t& pos, std::string& out) -> bool {
        return parse_json_string_at(body, pos, &out);
    }

    [[gnu::noinline, clang::minsize]] auto skip_json_value_at(std::string_view body, std::size_t& pos, unsigned depth) -> bool {
        if (depth > 32) return false;
        skip_json_ws(body, pos);
        if (pos >= body.size()) return false;
        char c = body[pos];
        if (c == '"') return parse_json_string_at(body, pos, nullptr);
        if (c == '{') {
            ++pos; skip_json_ws(body, pos);
            if (pos < body.size() && body[pos] == '}') { ++pos; return true; }
            for (;;) {
                if (!parse_json_string_at(body, pos, nullptr)) return false;
                skip_json_ws(body, pos); if (pos >= body.size() || body[pos++] != ':') return false;
                if (!skip_json_value_at(body, pos, depth + 1)) return false;
                skip_json_ws(body, pos); if (pos >= body.size()) return false;
                if (body[pos] == '}') { ++pos; return true; }
                if (body[pos++] != ',') return false;
            }
        }
        if (c == '[') {
            ++pos; skip_json_ws(body, pos);
            if (pos < body.size() && body[pos] == ']') { ++pos; return true; }
            for (;;) {
                if (!skip_json_value_at(body, pos, depth + 1)) return false;
                skip_json_ws(body, pos); if (pos >= body.size()) return false;
                if (body[pos] == ']') { ++pos; return true; }
                if (body[pos++] != ',') return false;
            }
        }
        if (body.substr(pos).starts_with("true")) { pos += 4; return true; }
        if (body.substr(pos).starts_with("false")) { pos += 5; return true; }
        if (body.substr(pos).starts_with("null")) { pos += 4; return true; }
        if (c == '-' || (c >= '0' && c <= '9')) {
            if (body[pos] == '-') ++pos;
            if (pos >= body.size() || body[pos] < '0' || body[pos] > '9') return false;
            while (pos < body.size() && body[pos] >= '0' && body[pos] <= '9') ++pos;
            if (pos < body.size() && body[pos] == '.') {
                ++pos;
                if (pos >= body.size() || body[pos] < '0' || body[pos] > '9') return false;
                while (pos < body.size() && body[pos] >= '0' && body[pos] <= '9') ++pos;
            }
            if (pos < body.size() && (body[pos] == 'e' || body[pos] == 'E')) {
                ++pos;
                if (pos < body.size() && (body[pos] == '+' || body[pos] == '-')) ++pos;
                if (pos >= body.size() || body[pos] < '0' || body[pos] > '9') return false;
                while (pos < body.size() && body[pos] >= '0' && body[pos] <= '9') ++pos;
            }
            return true;
        }
        return false;
    }

    inline auto is_valid_json_object(std::string_view body) -> bool {
        std::size_t pos = 0;
        skip_json_ws(body, pos);
        if (pos >= body.size() || body[pos] != '{') return false;
        if (!skip_json_value_at(body, pos, 0)) return false;
        skip_json_ws(body, pos);
        return pos == body.size();
    }

    [[gnu::noinline, clang::minsize]] auto find_json_field_pos(std::string_view body, std::string_view key) -> std::optional<std::size_t> {
        std::size_t pos = 0;
        skip_json_ws(body, pos);
        if (pos >= body.size() || body[pos++] != '{') return {};
        skip_json_ws(body, pos);
        if (pos < body.size() && body[pos] == '}') return {};
        std::string cur_key;
        for (;;) {
            if (!parse_json_string_at(body, pos, cur_key)) return {};
            skip_json_ws(body, pos);
            if (pos >= body.size() || body[pos++] != ':') return {};
            skip_json_ws(body, pos);
            if (cur_key == key) return pos;
            if (!skip_json_value_at(body, pos, 1)) return {};
            skip_json_ws(body, pos);
            if (pos >= body.size() || body[pos] == '}') return {};
            if (body[pos++] != ',') return {};
        }
    }

    inline auto extract_json_string(std::string_view body, std::string_view key) -> std::optional<std::string> {
        auto pos = find_json_field_pos(body, key);
        if (!pos || *pos >= body.size() || body[*pos] != '"') return {};
        std::string val;
        return parse_json_string_at(body, *pos, val) ? std::optional<std::string>(std::move(val)) : std::nullopt;
    }

    inline auto extract_json_uint(std::string_view body, std::string_view key) -> std::optional<std::uint64_t> {
        auto pos = find_json_field_pos(body, key);
        if (!pos || *pos >= body.size()) return {};
        std::size_t start = *pos, end = start;
        if (body[end] < '0' || body[end] > '9') return {};
        if (body[end] == '0' && end + 1 < body.size() && body[end + 1] >= '0' && body[end + 1] <= '9') return {};
        while (end < body.size() && body[end] >= '0' && body[end] <= '9') ++end;
        if (end < body.size() && body[end] != ',' && body[end] != '}' &&
            body[end] != ' ' && body[end] != '\t' && body[end] != '\r' && body[end] != '\n') return {};
        std::uint64_t value = 0;
        auto [ptr, ec] = std::from_chars(body.data() + start, body.data() + end, value);
        if (ec != std::errc{} || ptr != body.data() + end) return {};
        return value;
    }

    inline auto url_decode_once(std::string_view in, bool allow_slash = false) -> std::optional<std::string> {
        std::string out;
        out.reserve(in.size());
        for (std::size_t i = 0; i < in.size(); ++i) {
            if (in[i] == '%') {
                if (i + 2 >= in.size()) return {};
                int hi = encoding::hex_value(in[i + 1]), lo = encoding::hex_value(in[i + 2]);
                if (hi < 0 || lo < 0) return {};
                char ch = static_cast<char>((hi << 4) | lo);
                if (ch == '\0' || (!allow_slash && ch == '/')) return {};
                out.push_back(ch);
                i += 2;
            } else {
                out.push_back(in[i]);
            }
        }
        return out;
    }

    auto build_http_response(int status, std::string_view reason, std::string_view content_type,
        std::string_view body, std::string_view origin = {}) -> std::string {
        constexpr std::string_view version = "HTTP/1.1 ";
        constexpr std::string_view type_header = "\r\nContent-Type: ";
        constexpr std::string_view length_header = "\r\nContent-Length: ";
        constexpr std::string_view connection_headers = "\r\nConnection: close\r\nCache-Control: no-store\r\n";
        constexpr std::string_view cors_header = "Access-Control-Allow-Origin: ";
        constexpr std::string_view cors_vary = "\r\nVary: Origin\r\n";
        std::array<char, std::numeric_limits<int>::digits10 + 2> status_buffer;
        std::array<char, std::numeric_limits<std::size_t>::digits10 + 1> length_buffer;
        auto status_end = std::to_chars(status_buffer.data(), status_buffer.data() + status_buffer.size(), status).ptr;
        auto length_end = std::to_chars(length_buffer.data(), length_buffer.data() + length_buffer.size(), body.size()).ptr;
        std::string_view status_text(status_buffer.data(), status_end);
        std::string_view length_text(length_buffer.data(), length_end);
        auto cors_size = origin.empty() ? 0u : cors_header.size() + origin.size() + cors_vary.size();
        std::string response;
        response.reserve(version.size() + status_text.size() + 1 + reason.size() + type_header.size() +
            content_type.size() + length_header.size() + length_text.size() + connection_headers.size() +
            cors_size + 2 + body.size());
        response.append(version).append(status_text).append(" ").append(reason);
        response.append(type_header).append(content_type).append(length_header).append(length_text);
        response.append(connection_headers);
        if (!origin.empty()) response.append(cors_header).append(origin).append(cors_vary);
        response.append("\r\n").append(body);
        return response;
    }

    inline auto json_error(int status, std::string_view reason, std::string_view code, std::string_view msg) -> std::string {
        auto body = std::format("{{\"error\":{{\"code\":{},\"message\":{}}}}}\n",
            json_escape(code), json_escape(msg));
        return build_http_response(status, reason, "application/json", body);
    }

    auto append_component_health_json(std::string& out, control_api::ComponentHealth const& c,
        std::size_t count_override = 0) -> void {
        append_json_text(out, "{\"state\":", c.state);
        out += c.healthy ? ",\"healthy\":true" : ",\"healthy\":false";
        append_json_number(out, ",\"count\":", std::max(c.count, count_override));
        append_optional_text(out, ",\"detail\":", c.detail);
        out.push_back('}');
    }

    auto append_reload_health_json(std::string& out, control_api::ControlSnapshot const& snap) -> void {
        out += snap.reload.restart_required ? ",\"restart_required\":true" : ",\"restart_required\":false";
        out += ",\"restart_reasons\":";
        append_string_array_json(out, snap.reload.restart_reasons);
        out += ",\"components\":{\"listeners\":";
        append_component_health_json(out, snap.components.listeners, snap.listeners.size());
        out += ",\"dns\":";
        append_component_health_json(out, snap.components.dns);
        out += ",\"tun\":";
        append_component_health_json(out, snap.components.tun);
        out += ",\"endpoints\":";
        append_component_health_json(out, snap.components.endpoints, snap.endpoints.size());
        out += "}}\n";
    }

    auto render_health_json(control_api::ControlSnapshot const& snap) -> std::pair<bool, std::string> {
        bool ok = snap.components.listeners.healthy && snap.components.dns.healthy &&
            snap.components.tun.healthy && snap.components.endpoints.healthy;
        std::string out;
        out.reserve(320);
        out += ok ? "{\"status\":\"ok\"" : "{\"status\":\"degraded\"";
        append_json_text(out, ",\"instance\":", snap.instance);
        append_reload_health_json(out, snap);
        return {ok, std::move(out)};
    }

    auto render_status_json(control_api::ControlSnapshot const& snap) -> std::string {
        std::uint64_t up = 0, down = 0, dup = 0, ddown = 0, pup = 0, pdown = 0;
        std::size_t active = 0;
        auto add = [&](control_api::ListenerMetric const& l) {
            up += l.upload_bytes; down += l.download_bytes; dup += l.direct_upload_bytes;
            ddown += l.direct_download_bytes; pup += l.proxy_upload_bytes;
            pdown += l.proxy_download_bytes; active += l.active_sessions;
        };
        for (auto const& l : snap.listeners) add(l);
        if (snap.endpoint_traffic) add(*snap.endpoint_traffic);
        std::string out;
        out.reserve(768);
        append_json_text(out, "{\"instance\":", snap.instance);
        append_json_number(out, ",\"state\":\"running\",\"workers\":", snap.workers);
        append_json_number(out, ",\"listeners\":", snap.listeners.size());
        append_json_number(out, ",\"control_generation\":\"", snap.control_generation);
        append_json_number(out, "\",\"groups_version\":\"", snap.groups_version);
        append_json_number(out, "\",\"reload_id\":\"", snap.reload.last_operation_id);
        append_json_text(out, "\",\"reload_state\":", snap.reload.last_state);
        append_json_number(out, ",\"active_sessions\":", active);
        append_json_number(out, ",\"upload_bytes_total\":\"", up);
        append_json_number(out, "\",\"download_bytes_total\":\"", down);
        append_json_number(out, "\",\"direct_upload_bytes_total\":\"", dup);
        append_json_number(out, "\",\"direct_download_bytes_total\":\"", ddown);
        append_json_number(out, "\",\"proxy_upload_bytes_total\":\"", pup);
        append_json_number(out, "\",\"proxy_download_bytes_total\":\"", pdown);
        out.push_back('"');
        append_reload_health_json(out, snap);
        return out;
    }
    auto render_mode_json(control_api::ControlSnapshot const& snap) -> std::string {
        std::string out = std::format("{{\"mode\":{},\"outbound\":{}", json_escape(snap.route_mode), json_escape(snap.global_outbound));
        if (!snap.global_outbound_display_name.empty()) out += std::format(",\"outbound_display_name\":{}", json_escape(snap.global_outbound_display_name));
        return out + "}\n";
    }

    inline auto extract_bearer_token(std::string_view headers) noexcept -> std::string_view {
        auto rest = headers;
        while (!rest.empty()) {
            auto eol = rest.find("\r\n");
            auto line = rest.substr(0, eol);
            if (auto colon = line.find(':'); colon != std::string_view::npos) {
                auto name = line.substr(0, colon);
                if (name.size() == 13 && std::ranges::equal(name, std::string_view("authorization"),
                    [](char a, char b) { return std::tolower(static_cast<unsigned char>(a)) == b; })) {
                    auto val = line.substr(colon + 1);
                    while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) val.remove_prefix(1);
                    if (val.starts_with("Bearer ")) return val.substr(7);
                }
            }
            if (eol == std::string_view::npos) break;
            rest.remove_prefix(eol + 2);
        }
        return {};
    }

    inline auto parse_content_length(std::string_view head) noexcept -> std::optional<std::size_t> {
        auto first_eol = head.find("\r\n");
        if (first_eol == std::string_view::npos) return std::size_t{0};
        auto rest = head.substr(first_eol + 2);
        std::optional<std::size_t> seen;
        while (!rest.empty()) {
            auto eol = rest.find("\r\n");
            auto line = rest.substr(0, eol);
            if (auto colon = line.find(':'); colon != std::string_view::npos) {
                auto name = line.substr(0, colon);
                if (name.size() == 17 && std::ranges::equal(name, std::string_view("transfer-encoding"),
                    [](char a, char b) { return std::tolower(static_cast<unsigned char>(a)) == b; })) return std::nullopt;
                if (name.size() == 14 && std::ranges::equal(name, std::string_view("content-length"),
                    [](char a, char b) { return std::tolower(static_cast<unsigned char>(a)) == b; })) {
                    auto v = line.substr(colon + 1);
                    while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
                    while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.remove_suffix(1);
                    if (v.empty() || !std::ranges::all_of(v, [](unsigned char c) { return c >= '0' && c <= '9'; }))
                        return std::nullopt;
                    std::size_t parsed = 0;
                    auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), parsed);
                    if (ec != std::errc{} || end != v.data() + v.size()) return std::nullopt;
                    if (seen && *seen != parsed) return std::nullopt;
                    seen = parsed;
                }
            }
            if (eol == std::string_view::npos) break;
            rest.remove_prefix(eol + 2);
        }
        return seen.value_or(0);
    }

    inline auto find_query_param_raw(std::string_view query, std::string_view key) noexcept -> std::optional<std::string_view> {
        while (!query.empty()) {
            auto amp = query.find('&');
            auto pair = amp == std::string_view::npos ? query : query.substr(0, amp);
            if (auto eq = pair.find('='); eq != std::string_view::npos && pair.substr(0, eq) == key) return pair.substr(eq + 1);
            if (amp == std::string_view::npos) break;
            query.remove_prefix(amp + 1);
        }
        return std::nullopt;
    }

    inline auto parse_query_param(std::string_view query, std::string_view key) -> std::optional<std::string> {
        auto raw = find_query_param_raw(query, key);
        return raw ? url_decode_once(*raw, true) : std::nullopt;
    }

    // The producer escapes each message once. Never advance past a complete
    // entry that did not fit the peer's current write budget.
    inline auto consume_log_stream(std::string_view wire, std::string& cursor, auto emit) -> void {
        auto end = wire.find('\n');
        auto number = [](std::string_view s) -> std::uint64_t {
            if (s.empty()) return 0;
            std::uint64_t value = 0;
            auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), value);
            return ec == std::errc{} && ptr == s.data() + s.size() ? value : 0;
        };
        auto next = number(wire.substr(0, end));
        if (end != wire.npos) {
            std::string_view last;
            do {
                wire.remove_prefix(end + 1);
                end = wire.find('\n');
                auto line = wire.substr(0, end);
                if (!emit(line)) break;
                last = line;
            } while (end != wire.npos);
            if (last.empty()) return;
            next = extract_json_uint(last, "seq").value_or(0);
        }
        if (next > number(cursor)) cursor = std::to_string(next);
    }

    inline constexpr std::array<std::string_view, 5> log_query_keys{"since", "level", "domain", "search", "limit"};
    struct LogQuery {
        std::vector<std::string> args;
    };

    inline auto parse_log_query(std::string_view query) -> std::expected<LogQuery, std::string> {
        LogQuery result;
        if (auto tail = find_query_param_raw(query, "tail")) {
            auto value = url_decode_once(*tail);
            if (!value || (*value != "0" && *value != "1")) return std::unexpected("invalid-tail");
            if (*value == "1") {
                if (find_query_param_raw(query, "since"))
                    return std::unexpected("invalid-tail");
                result.args.emplace_back("tail=1");
            }
        }
        for (auto key : log_query_keys) {
            auto raw = find_query_param_raw(query, key);
            if (!raw) continue;
            auto v = url_decode_once(*raw, true);
            if (!v) return std::unexpected("invalid-query");
            if (v->empty()) continue;
            result.args.emplace_back(key).append("=").append(*v);
        }
        return result;
    }

    auto render_diagnostics_json(control_api::ControlSnapshot const& snap) -> std::string {
        std::size_t active = snap.endpoint_traffic ? snap.endpoint_traffic->active_sessions : 0;
        for (auto const& l : snap.listeners) active += l.active_sessions;
        auto out = std::format(
            "{{\"instance\":{},\"control_generation\":\"{}\",\"authorized_requests\":{},\"unauthorized_requests\":{},"
            "\"expired_requests\":{},\"reply_failed\":{},\"quic_excessive_load\":{},\"listeners\":{},\"active_connections\":{},"
            "\"dns_detour_timeouts\":{{\"connect\":{},\"send\":{},\"receive\":{}}},\"dns_detour_connect_timeouts\":{{",
            json_escape(snap.instance), snap.control_generation, snap.authorized_requests, snap.unauthorized_requests,
            snap.expired_requests, snap.reply_failed, snap.quic_excessive_load, snap.listeners.size(), active,
            snap.dns_detour_timeouts[0], snap.dns_detour_timeouts[1], snap.dns_detour_timeouts[2]);
        auto counters = [&](std::span<std::string_view const> names, std::span<std::uint64_t const> counts) {
            for (std::size_t i = 0; i < counts.size(); ++i) {
                if (i) out.push_back(',');
                std::format_to(std::back_inserter(out), "\"{}\":{}", names[i], counts[i]);
            }
        };
        counters(net::connect_stage_names, snap.dns_detour_connect_timeouts);
        out.append("},\"tun_tcp_resets\":{");
        counters(relay::tcp_reset_reason_names, snap.tun_tcp_resets);
        out.append("}}\n");
        return out;
    }

    auto render_events_json(std::string_view wire) -> std::string {
        auto nl = wire.find('\n');
        auto head = nl == std::string_view::npos ? wire : wire.substr(0, nl);
        auto rest = nl == std::string_view::npos ? std::string_view{} : wire.substr(nl + 1);
        auto next_v = wire_kv(head, "next"), latest_v = wire_kv(head, "latest");
        std::string out = std::format("{{\"instance\":{},\"next\":{},\"latest\":{},\"gap\":{},\"events\":[",
            json_escape(wire_kv(head, "instance")), next_v.empty() ? "0" : next_v,
            latest_v.empty() ? "0" : latest_v, wire_kv(head, "gap") == "1" ? "true" : "false");
        bool first = true;
        while (!rest.empty()) {
            auto end = rest.find('\n');
            auto line = end == std::string_view::npos ? rest : rest.substr(0, end);
            rest = end == std::string_view::npos ? std::string_view{} : rest.substr(end + 1);
            if (line.empty()) continue;
            if (!first) out.push_back(',');
            first = false;
            auto id_v = wire_kv(line, "id"), ev_v = wire_kv(line, "event");
            auto gen_v = wire_kv(line, "control-generation"), op_v = wire_kv(line, "operation");
            out += std::format("{{\"id\":{},\"event\":{},\"control_generation\":{}",
                id_v.empty() ? "0" : id_v, json_escape(ev_v), gen_v.empty() ? "0" : gen_v);
            if (!op_v.empty()) out += std::format(",\"operation\":{}", op_v);
            out.push_back('}');
        }
        out += "]}\n";
        return out;
    }
}
