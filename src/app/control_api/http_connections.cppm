export module control_api.http_connections;
import std;
import control_api.http_format;
import control_api.http_stream;

export namespace control_api::http_detail {
    // Mutations require a complete snapshot identity. Reject unknown, missing
    // and repeated fields rather than accepting ambiguous commands.
    inline auto handle_endpoint_action(std::string_view body, StreamCommandFn command) -> std::string {
        constexpr std::array<std::string_view, 6> keys{"name","action","instance","control_generation","network_revision","target"};
        std::array<std::string, keys.size()> values;
        std::size_t pos = 0;
        auto take = [&](char c) {
            skip_json_ws(body, pos);
            if (pos == body.size() || body[pos] != c) return false;
            ++pos;
            return true;
        };
        auto invalid = [] { return json_error(400, "Bad Request", "invalid-action", "expected endpoint action and snapshot identity"); };
        if (body.size() > 4096 || !take('{')) return invalid();
        std::string key;
        for (std::size_t i = 0; i < keys.size(); ++i) {
            if (i == 5) {
                skip_json_ws(body, pos);
                if (pos < body.size() && body[pos] == '}') break;
            }
            if ((i && !take(',')) || !parse_json_string_at(body, pos, key) || !take(':')) return invalid();
            auto field = std::ranges::find(keys, key);
            if (field == keys.end()) return invalid();
            auto& value = values[field - keys.begin()];
            if (!value.empty()) return invalid();
            skip_json_ws(body, pos);
            if (key == "network_revision" && pos < body.size() && body[pos] != '"') {
                auto start = pos;
                while (pos < body.size() && body[pos] >= '0' && body[pos] <= '9') ++pos;
                value = body.substr(start, pos - start);
                if (value.size() > 1 && value.front() == '0') return invalid();
            } else if (!parse_json_string_at(body, pos, value)) return invalid();
            if (value.empty() || value.find('\0') != std::string::npos) return invalid();
        }
        if (!take('}')) return invalid();
        skip_json_ws(body, pos);
        if (pos != body.size()) return invalid();
        for (std::size_t i = 0; i < 5; ++i) if (values[i].empty()) return invalid();
        bool targeted = values[1] == "select-exit" || values[1] == "ping";
        if (targeted == values[5].empty()) return invalid();
        std::array<std::string_view, 7> args{"endpoint-action", values[0], values[1], values[2], values[3], values[4], values[5]};
        auto result = command(std::span(args).first(targeted ? 7 : 6));
        if (!result) {
            auto const& e = result.error();
            if (e == "unknown-endpoint") return json_error(404, "Not Found", e, e);
            if (e == "invalid-revision" || e == "invalid-target") return invalid();
            if (e == "permission-denied") return json_error(403, "Forbidden", e, e);
            return json_error(409, "Conflict", e, e);
        }
        return build_http_response(202, "Accepted", "application/json", "{\"accepted\":true}\n");
    }

    // Validate the entire confirmation snapshot before enqueueing any closes.
    inline auto parse_connection_ids(std::string_view body) -> std::optional<std::vector<std::string>> {
        std::size_t pos = 0;
        auto take = [&](char ch) {
            skip_json_ws(body, pos);
            if (pos == body.size() || body[pos] != ch) return false;
            ++pos;
            return true;
        };
        std::string key;
        if (!take('{')) return {};
        skip_json_ws(body, pos);
        if (!parse_json_string_at(body, pos, key) || key != "ids" || !take(':') || !take('[')) return {};
        std::vector<std::string> ids;
        do {
            auto& id = ids.emplace_back();
            skip_json_ws(body, pos);
            if (ids.size() > 256 || !parse_json_string_at(body, pos, id) || id.empty() || id.front() == '0') return {};
            std::uint64_t number{};
            auto [end, ec] = std::from_chars(id.data(), id.data() + id.size(), number);
            if (ec != std::errc{} || end != id.data() + id.size() || !number) return {};
        } while (take(','));
        if (!take(']') || !take('}')) return {};
        skip_json_ws(body, pos);
        if (pos != body.size()) return {};
        std::ranges::sort(ids);
        ids.erase(std::ranges::unique(ids).begin(), ids.end());
        return ids;
    }

    inline auto handle_close_batch(std::string_view body, StreamCommandFn command) -> std::string {
        auto ids = parse_connection_ids(body);
        if (!ids) return json_error(400, "Bad Request", "invalid-ids", "expected 1 to 256 decimal ID strings");
        std::vector<std::string> failed, expired;
        for (auto const& id : *ids) {
            std::array<std::string_view, 2> args{"close-any", id};
            auto result = command(args);
            if (!result) (result.error() == "unknown-connection" ? expired : failed).push_back(id);
        }
        return build_http_response(200, "OK", "application/json",
            std::format("{{\"closed\":{},\"failed\":{},\"expired\":{}}}\n",
                ids->size() - failed.size() - expired.size(), render_string_array_json(failed), render_string_array_json(expired)));
    }

    inline auto handle_delete_connection(std::string_view path, StreamCommandFn command) -> std::string {
        if (path == "/v1/connections") {
            std::array<std::string_view, 1> args{"close-all"};
            auto res = command(args);
            if (!res) return json_error(409, "Conflict", res.error(), res.error());
            std::string_view count = "0";
            if (res->starts_with("closed=")) {
                count = std::string_view(*res).substr(7);
                while (!count.empty() && (count.back() == '\n' || count.back() == '\r')) count.remove_suffix(1);
            }
            return build_http_response(200, "OK", "application/json",
                std::format("{{\"closed\":{}}}\n", count.empty() ? "0" : count));
        }
        {
            auto id = path.substr(16);
            if (id.empty() || id.contains('/'))
                return json_error(400, "Bad Request", "invalid-id", "expected numeric connection id");
            std::array<std::string_view, 2> args{"close-any", id};
            auto res = command(args);
            if (!res) {
                int code = res.error() == "unknown-connection" ? 404 : (res.error() == "invalid-id" ? 400 : 409);
                return json_error(code, code == 404 ? "Not Found" : (code == 400 ? "Bad Request" : "Conflict"),
                    res.error(), res.error());
            }
            return build_http_response(200, "OK", "application/json",
                std::format("{{\"id\":{},\"closed\":true}}\n", json_escape(id)));
        }
    }
}
