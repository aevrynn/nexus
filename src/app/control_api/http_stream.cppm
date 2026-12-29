// Deferred HTTP requests and shared WebSocket helpers for control_api HTTP server.
export module control_api.http_stream;

import std;
import control_api.http_format;
import control_api.http_socket;
import control_api.types;
import functional;

export namespace control_api::http_detail {
    using StreamClock = std::chrono::steady_clock;
    using StreamCommandFn = functional::function_ref<std::expected<std::string, std::string>(std::span<std::string_view const>)>;
    using StreamSnapshotFn = functional::function_ref<ControlSnapshot(SnapshotFields, std::optional<std::uint64_t>)>;

    inline constexpr std::uint8_t kWsChanLogs = 1u << 0;
    inline constexpr std::uint8_t kWsChanConnections = 1u << 1;
    inline constexpr std::uint8_t kWsChanMetrics = 1u << 2;
    inline constexpr std::uint8_t kWsChanEndpoints = 1u << 3;
    inline constexpr auto kWsSnapshots = kWsChanConnections | kWsChanMetrics | kWsChanEndpoints;
    inline auto format_ws_channels_reply(std::uint8_t channels) -> std::string {
        std::string out = "{\"type\":\"subscribed\",\"channels\":[";
        bool first = true;
        auto add = [&](std::uint8_t bit, std::string_view name) {
            if (!(channels & bit)) return;
            if (!first) out.push_back(',');
            first = false; out.push_back('"'); out.append(name); out.push_back('"');
        };
        add(kWsChanLogs, "logs"); add(kWsChanConnections, "connections"); add(kWsChanMetrics, "metrics"); add(kWsChanEndpoints, "endpoints");
        return out + "]}";
    }

    inline auto ws_strip_trailing_nl(std::string s) -> std::string {
        while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
        return s;
    }

    inline auto poll_logs(StreamCommandFn command, std::string_view cursor) -> std::expected<std::string, std::string> {
        constexpr std::string_view prefix = "since=";
        std::array<char, 26> storage;
        std::string overflow;
        std::string_view since;
        if (cursor.size() <= storage.size() - prefix.size()) {
            std::ranges::copy(cursor, std::ranges::copy(prefix, storage.begin()).out);
            since = {storage.data(), prefix.size() + cursor.size()};
        } else since = overflow.assign(prefix).append(cursor);
        std::array<std::string_view, 4> args{"logs", since, "limit=64", "stream"};
        return command(args);
    }
    inline constexpr auto kPeerIoTimeout = std::chrono::seconds(2);
    inline constexpr auto kProbePollInterval = std::chrono::milliseconds(10);
    inline constexpr auto kProbeQueueAndReplyLimit = std::chrono::seconds(65);
    inline constexpr std::string_view kDefaultProbeUrl = "https://www.gstatic.com/generate_204";
    inline constexpr std::size_t kMaxRequestBytes = 64 * 1024;
    enum class RequestStatus { incomplete, ready, invalid_length, too_large };

    // Store offsets only. The request buffer can move between reads.
    struct RequestFraming {
        std::size_t header_end = std::string_view::npos;
        std::size_t request_size = 0;

        auto update(std::string_view input, std::size_t previous_size) noexcept -> RequestStatus {
            if (header_end == input.npos) {
                // The terminator can straddle the boundary between two reads.
                auto end = input.find("\r\n\r\n", previous_size > 3 ? previous_size - 3 : 0);
                if (end == input.npos) return RequestStatus::incomplete;
                auto length = parse_content_length(input.substr(0, end));
                if (!length) return RequestStatus::invalid_length;
                if (*length > kMaxRequestBytes) return RequestStatus::too_large;
                header_end = end;
                request_size = header_end + 4 + *length;
            }
            return input.size() >= request_size ? RequestStatus::ready : RequestStatus::incomplete;
        }
    };

    struct Peer {
        Fd fd{Fd::kInvalidHandle};
        std::string in;
        RequestFraming framing;
        std::string out;
        std::size_t out_offset = 0;
        bool writing = false;
        std::uint64_t pending_probe_id = 0;
        std::uint64_t pending_dns_query_id = 0;
        std::string cors_origin;
        StreamClock::time_point deadline{};
        StreamClock::time_point probe_hard_deadline{};
        StreamClock::time_point next_stream_poll{};
        [[nodiscard]] auto has_pending_probe() const noexcept -> bool { return pending_probe_id != 0; }
        [[nodiscard]] auto has_pending_dns_query() const noexcept -> bool { return pending_dns_query_id != 0; }
    };

    struct ParsedHttpRequest {
        std::string_view method, path, query, headers, body, target;
        bool valid = false;
    };

    inline auto parse_http_request_head(std::string_view raw, std::size_t hdr_end) noexcept -> ParsedHttpRequest {
        auto head = raw.substr(0, hdr_end);
        auto body = raw.substr(hdr_end + 4);
        auto first_eol = head.find("\r\n");
        auto req_line = head.substr(0, first_eol);
        auto sp1 = req_line.find(' ');
        auto sp2 = sp1 == std::string_view::npos ? std::string_view::npos : req_line.find(' ', sp1 + 1);
        if (sp1 == std::string_view::npos || sp2 == std::string_view::npos) return {};
        auto method = req_line.substr(0, sp1);
        auto target = req_line.substr(sp1 + 1, sp2 - sp1 - 1);
        std::string_view path = target, query;
        if (auto q = target.find('?'); q != std::string_view::npos) {
            path = target.substr(0, q);
            query = target.substr(q + 1);
        }
        auto headers = first_eol == std::string_view::npos ? std::string_view{} : head.substr(first_eol + 2);
        return {method, path, query, headers, body, target, true};
    }

    struct ProbeRequestParams {
        std::string url{kDefaultProbeUrl};
        std::uint32_t timeout_ms = 5000;
        std::string mode{"http"};
    };

    inline auto is_outbound_probe_route(std::string_view method, std::string_view path) noexcept -> bool {
        return method == "POST" && path.size() > 20 &&
            path.starts_with("/v1/outbounds/") && path.ends_with("/probe");
    }

    inline auto probe_error_response(std::string_view code) -> std::string {
        if (code == "unknown-outbound" || code == "unknown-probe")
            return json_error(404, "Not Found", code, code);
        if (code == "invalid-probe-url" || code == "invalid-body" || code == "invalid-timeout" ||
            code == "invalid-mode" || code == "invalid-outbound" || code == "invalid-id")
            return json_error(400, "Bad Request", code, code);
        if (code == "probe-busy")
            return json_error(429, "Too Many Requests", code, "probe queue is full");
        return json_error(409, "Conflict", code, code);
    }

    inline auto parse_probe_body(std::string_view body) -> std::expected<ProbeRequestParams, std::string> {
        while (!body.empty() && (body.front() == ' ' || body.front() == '\t' || body.front() == '\r' || body.front() == '\n'))
            body.remove_prefix(1);
        while (!body.empty() && (body.back() == ' ' || body.back() == '\t' || body.back() == '\r' || body.back() == '\n'))
            body.remove_suffix(1);
        ProbeRequestParams params{};
        if (body.empty()) return params;
        if (!is_valid_json_object(body)) return std::unexpected("invalid-body");
        if (find_json_field_pos(body, "url")) {
            auto u = extract_json_string(body, "url");
            if (!u || u->empty()) return std::unexpected("invalid-probe-url");
            params.url = std::move(*u);
        }
        if (find_json_field_pos(body, "timeout_ms")) {
            auto t = extract_json_uint(body, "timeout_ms");
            if (!t || *t == 0 || *t > 3600000u) return std::unexpected("invalid-timeout");
            params.timeout_ms = static_cast<std::uint32_t>(std::clamp<std::uint64_t>(*t, 200u, 30000u));
        }
        if (find_json_field_pos(body, "mode")) {
            auto m = extract_json_string(body, "mode");
            if (!m || (*m != "http" && *m != "http-reuse" && *m != "h2-ping")) return std::unexpected("invalid-mode");
            params.mode = std::move(*m);
        }
        return params;
    }

    struct ParsedProbeWire {
        std::uint64_t id = 0;
        std::string outbound;
        std::string resolved;
        std::string state;
        std::optional<std::uint64_t> latency_ms;
        std::optional<std::uint16_t> status_code;
        std::string url;
    };

    inline auto parse_probe_wire(std::string_view wire) -> ParsedProbeWire {
        ParsedProbeWire out{};
        auto nl = wire.find('\n');
        auto line = nl == std::string_view::npos ? wire : wire.substr(0, nl);
        while (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        while (!line.empty()) {
            while (!line.empty() && line.front() == ' ') line.remove_prefix(1);
            if (line.empty()) break;
            auto sp = line.find(' ');
            auto tok = sp == std::string_view::npos ? line : line.substr(0, sp);
            line = sp == std::string_view::npos ? std::string_view{} : line.substr(sp + 1);
            auto eq = tok.find('=');
            if (eq == std::string_view::npos) continue;
            auto k = tok.substr(0, eq), v = tok.substr(eq + 1);
            if (k == "id") {
                std::uint64_t n = 0;
                auto [e, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
                if (ec == std::errc{} && e == v.data() + v.size()) out.id = n;
            } else if (k == "outbound") {
                out.outbound = std::string(v);
            } else if (k == "resolved") {
                out.resolved = std::string(v);
            } else if (k == "state") {
                out.state = std::string(v);
            } else if (k == "latency-ms") {
                std::uint64_t n = 0;
                auto [e, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
                if (ec == std::errc{} && e == v.data() + v.size()) out.latency_ms = n;
            } else if (k == "status-code") {
                std::uint16_t n = 0;
                auto [e, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
                if (ec == std::errc{} && e == v.data() + v.size()) out.status_code = n;
            } else if (k == "url") {
                out.url = std::string(v);
            }
        }
        return out;
    }

    auto render_probe_result_json(ParsedProbeWire const& r) -> std::string {
        std::string out = std::format("{{\"outbound\":{},\"resolved_outbound\":{},\"state\":{},\"latency_ms\":",
            json_escape(r.outbound), json_escape(r.resolved), json_escape(r.state));
        if (r.latency_ms) out += std::to_string(*r.latency_ms);
        else out += "null";
        if (r.status_code) out += std::format(",\"status_code\":{}", *r.status_code);
        out += std::format(",\"url\":{}}}\n", json_escape(r.url));
        return out;
    }

    inline auto invoke_outbound_probe(std::string_view path, std::string_view body, StreamCommandFn command)
        -> std::expected<std::pair<ParsedProbeWire, std::uint32_t>, std::string> {
        auto raw_tag = path.substr(14, path.size() - 20);
        auto tag = url_decode_once(raw_tag);
        if (!tag || tag->empty() || tag->contains('/'))
            return std::unexpected(probe_error_response("invalid-outbound"));
        auto params = parse_probe_body(body);
        if (!params) return std::unexpected(probe_error_response(params.error()));
        auto timeout_str = std::to_string(params->timeout_ms);
        std::array<std::string_view, 5> args{"probe-outbound", *tag, params->url, timeout_str, params->mode};
        auto enqueued = command(args);
        if (!enqueued) return std::unexpected(probe_error_response(enqueued.error()));
        auto parsed = parse_probe_wire(*enqueued);
        if (!parsed.id) return std::unexpected(probe_error_response("probe-unavailable"));
        if (parsed.url.empty()) parsed.url = params->url;
        return std::pair{std::move(parsed), params->timeout_ms};
    }

    inline auto start_deferred_probe(Peer& peer, std::string_view path, std::string_view body,
        StreamClock::time_point now, StreamCommandFn command) -> void {
        auto started = invoke_outbound_probe(path, body, command);
        if (!started) {
            auto resp = std::move(started.error());
            if (!peer.cors_origin.empty()) {
                if (auto pos = resp.find("\r\n\r\n"); pos != std::string::npos)
                    resp.insert(pos, std::format("\r\nAccess-Control-Allow-Origin: {}\r\nVary: Origin", peer.cors_origin));
            }
            peer.out = std::move(resp);
            peer.out_offset = 0;
            peer.writing = true;
            return;
        }
        peer.pending_probe_id = started->first.id;
        auto budget = std::chrono::milliseconds(started->second);
        peer.probe_hard_deadline = now + kProbeQueueAndReplyLimit + budget;
        peer.deadline = now + budget + std::chrono::seconds(2);
        peer.next_stream_poll = now;
    }

    inline auto poll_deferred_probe(Peer& peer, StreamClock::time_point now, StreamCommandFn command) -> void {
        auto id_str = std::to_string(peer.pending_probe_id);
        std::array<std::string_view, 2> args{"probe-result", id_str};
        auto res = command(args);
        if (!res) {
            auto resp = probe_error_response(res.error());
            if (!peer.cors_origin.empty()) {
                if (auto pos = resp.find("\r\n\r\n"); pos != std::string::npos)
                    resp.insert(pos, std::format("\r\nAccess-Control-Allow-Origin: {}\r\nVary: Origin", peer.cors_origin));
            }
            peer.out = std::move(resp);
            peer.out_offset = 0;
            peer.pending_probe_id = 0;
            peer.writing = true;
            peer.deadline = now + kPeerIoTimeout;
            return;
        }
        auto parsed = parse_probe_wire(*res);
        if (parsed.state == "pending") {
            peer.deadline = std::min(peer.probe_hard_deadline, now + std::chrono::seconds(5));
            peer.next_stream_poll = now + kProbePollInterval;
            return;
        }
        auto resp = build_http_response(200, "OK", "application/json", render_probe_result_json(parsed));
        if (!peer.cors_origin.empty()) {
            if (auto pos = resp.find("\r\n\r\n"); pos != std::string::npos)
                resp.insert(pos, std::format("\r\nAccess-Control-Allow-Origin: {}\r\nVary: Origin", peer.cors_origin));
        }
        peer.out = std::move(resp);
        peer.out_offset = 0;
        peer.pending_probe_id = 0;
        peer.writing = true;
        peer.deadline = now + kPeerIoTimeout;
    }

    inline auto handle_direct_outbound_probe(std::string_view path, std::string_view body,
        StreamCommandFn command) -> std::string {
        auto started = invoke_outbound_probe(path, body, command);
        if (!started) return std::move(started.error());
        auto id_str = std::to_string(started->first.id);
        std::array<std::string_view, 2> args{"probe-result", id_str};
        if (auto res = command(args); res) {
            auto parsed = parse_probe_wire(*res);
            if (parsed.state != "pending")
                return build_http_response(200, "OK", "application/json", render_probe_result_json(parsed));
        }
        auto const& p = started->first;
        return build_http_response(202, "Accepted", "application/json",
            std::format("{{\"id\":{},\"outbound\":{},\"resolved_outbound\":{},\"state\":\"pending\",\"url\":{}}}\n",
                p.id, json_escape(p.outbound), json_escape(p.resolved), json_escape(p.url)));
    }

    inline auto flush_peer_writes(Peer& peer) noexcept -> bool {
        while (peer.out_offset < peer.out.size()) {
            std::size_t n = 0;
            auto status = send_nonblocking(peer.fd,
                std::span<char const>(peer.out.data() + peer.out_offset, peer.out.size() - peer.out_offset), n);
            if (status == SocketIoStatus::ok) {
                peer.out_offset += n;
            } else {
                return status == SocketIoStatus::closed;
            }
        }
        return true;
    }

    inline auto compute_peers_poll_delay(std::span<Peer const> peers, StreamClock::time_point now) noexcept
        -> std::optional<std::chrono::milliseconds> {
        if (peers.empty()) return std::nullopt;
        std::chrono::milliseconds min_wait(100);
        for (auto const& p : peers) {
            if ((!p.has_pending_probe() && !p.has_pending_dns_query()) || p.out_offset < p.out.size())
                return std::chrono::milliseconds(5);
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(p.next_stream_poll - now);
            min_wait = std::min(min_wait, std::max(rem, std::chrono::milliseconds(1)));
        }
        return min_wait;
    }
}
