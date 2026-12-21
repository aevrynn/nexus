module control_api;

import std;
import config;
import control_api.http_socket;
import control_api.ssmapi_bridge;
import control_api.types;
import control_api.http_format;
import control_api.http_security;
import control_api.http_stream;
import control_api.http_extra_routes;
import control_api.dashboard_static;
import control_api.http_ws;
import crypto;
import metrics;
import platform.ip_address;
import rulefile;

namespace control_api {
    using namespace http_detail;
    namespace {
        constexpr std::size_t kMaxPeers = 128;
        constexpr std::size_t kMaxRequestBytes = 64 * 1024;
        constexpr auto kPeerTimeout = std::chrono::seconds(2);
    }

    auto HttpControlServer::check_auth(std::string_view headers, std::string_view query) -> bool {
        if (query_has_forbidden_secret(query)) { ++unauthorized_; return false; }
        if (token_.empty()) { ++authorized_; return true; }
        auto provided = extract_bearer_token(headers);
        auto bytes = std::span(reinterpret_cast<std::uint8_t const*>(provided.data()), provided.size());
        bool ok = !provided.empty() && crypto::constant_time_equal(token_, bytes);
        if (ok) ++authorized_; else ++unauthorized_;
        return ok;
    }

    auto HttpControlServer::fetch_snapshot(ScopedSnapshotBuilder snapshot, SnapshotFields f,
        std::optional<std::uint64_t> cid) const -> ControlSnapshot {
        auto snap = snapshot(f, cid);
        snap.authorized_requests += authorized_;
        snap.unauthorized_requests += unauthorized_;
        snap.expired_requests += expired_;
        return snap;
    }

    auto HttpControlServer::handle_request(std::string_view raw, ScopedSnapshotBuilder snapshot, CommandHandler command) -> std::string {
        auto header_end = raw.find("\r\n\r\n");
        if (header_end == std::string_view::npos) return json_error(400, "Bad Request", "bad-request", "malformed HTTP");
        auto req = parse_http_request_head(raw, header_end);
        if (!req.valid) return json_error(400, "Bad Request", "invalid-request", "invalid request line");
        auto [method, path, query, headers, body, _] = req;
        auto target = query.empty() ? std::string(path) : (std::string(path) + "?" + std::string(query));
        bool is_ssmapi = ssmapi_enabled_ && (ssmapi_prefix_ == "/" || path == ssmapi_prefix_ || path.starts_with(ssmapi_prefix_ + "/") || path == "/server/v1" || path.starts_with("/server/v1/"));
        bool is_api = is_ssmapi || path == "/v1" || path.starts_with("/v1/") || path == "/metrics";
        if (!is_api) {
            if (!is_allowed_host_header(extract_header_value(headers, "host"), listen_host_))
                return json_error(403, "Forbidden", "host-not-allowed", "Host header is not an allowed listen authority");
            if (!dashboard_root_.empty()) return serve_dashboard_request(dashboard_root_, method, path);
            if (dashboard_embedded_) return serve_embedded_dashboard_request(method, path, headers);
        }
        auto req_origin = extract_header_value(headers, "origin");
        auto matched_cors = match_cors_origin(cors_allow_origins_, req_origin);
        auto with_cors = [&](std::string resp) -> std::string {
            return matched_cors ? inject_cors_headers(std::move(resp), *matched_cors) : std::move(resp);
        };
        if (auto guard = check_api_browser_guards(req, listen_host_, cors_allow_origins_, matched_cors))
            return *guard;
        if (is_api && method == "OPTIONS" && !cors_allow_origins_.empty()) {
            if (!matched_cors) return json_error(403, "Forbidden", "cors-origin-denied", "origin is not allowed");
            return cors_preflight_response(*matched_cors);
        }
        if (path == "/v1/ws") {
            auto up = evaluate_ws_upgrade(req, token_, cors_allow_origins_);
            if (up.auth_failed) ++unauthorized_; else if (up.authenticated) ++authorized_;
            return up.upgraded ? std::move(up.http_response) : with_cors(std::move(up.http_response));
        }
        if (!check_auth(headers, query))
            return with_cors(json_error(401, "Unauthorized", "unauthorized", "missing or invalid bearer token"));

        if (is_ssmapi) {
            if (auto res = ssmapi_.dispatch(ssmapi_prefix_, method, target, body)) {
                auto const* reason = res->first == 201 ? "Created" : res->first == 204 ? "No Content" :
                    res->first == 400 ? "Bad Request" : res->first == 404 ? "Not Found" : "OK";
                return with_cors(build_http_response(res->first, reason, "application/json",
                    res->second.empty() ? std::string{} : res->second + "\n"));
            }
        }

        auto fetch = [&](SnapshotFields f, std::optional<std::uint64_t> cid = std::nullopt) -> ControlSnapshot {
            return fetch_snapshot(snapshot, f, cid);
        };

        if (method == "GET" && path == "/v1/health") {
            auto [ok, hbody] = render_health_json(fetch(SnapshotFields::meta));
            return with_cors(build_http_response(ok ? 200 : 503, ok ? "OK" : "Service Unavailable", "application/json", hbody));
        }
        if (method == "GET" && path == "/v1/status")
            return with_cors(build_http_response(200, "OK", "application/json",
                render_status_json(fetch(SnapshotFields::meta | SnapshotFields::listeners))));
        if (method == "GET" && path.starts_with("/v1/operations/"))
            return with_cors(handle_get_operation(path.substr(15), command));
        if (method == "GET" && path == "/v1/mode")
            return with_cors(build_http_response(200, "OK", "application/json", render_mode_json(fetch(SnapshotFields::meta))));
        if (method == "GET" && path == "/v1/endpoints")
            return with_cors(build_http_response(200, "OK", "application/json", render_endpoints_json(fetch(SnapshotFields::endpoints))));
        if (method == "GET" && (path == "/v1/outbounds" || path == "/v1/groups"))
            return with_cors(build_http_response(200, "OK", "application/json",
                render_outbounds_response_json(fetch(SnapshotFields::meta | SnapshotFields::groups | SnapshotFields::endpoints))));
        if (method == "GET" && path == "/v1/rules")
            return with_cors(build_http_response(200, "OK", "application/json", render_rules_json(fetch(SnapshotFields::rules))));
        if (method == "GET" && path == "/v1/dns/query")
            return with_cors(handle_direct_dns_query(query, command));
        if (method == "GET" && path == "/v1/connections") {
            auto parse_u = [&](std::string_view key, auto& out, bool nz = false) -> int {
                auto raw_q = find_query_param_raw(query, key);
                if (!raw_q) return 0;
                auto s = url_decode_once(*raw_q);
                if (!s || s->empty()) return -1;
                auto [e, ec] = std::from_chars(s->data(), s->data() + s->size(), out);
                return (ec == std::errc{} && e == s->data() + s->size() && (!nz || out > 0)) ? 1 : -1;
            };
            std::optional<std::uint64_t> cursor; std::optional<std::size_t> limit; std::uint64_t cv = 0; std::size_t lv = 0;
            int rc = parse_u("cursor", cv), rl = parse_u("limit", lv, true);
            if (rc < 0 || rl < 0) return with_cors(json_error(400, "Bad Request", "invalid-query", rc < 0 ? "malformed cursor" : "malformed limit"));
            if (rc > 0) cursor = cv;
            if (rl > 0) limit = lv;
            return with_cors(build_http_response(200, "OK", "application/json", render_connections_json(fetch(SnapshotFields::connections), cursor, limit, max_page_)));
        }
        if (method == "GET" && path.starts_with("/v1/connections/")) {
            auto id_str = path.substr(16);
            std::uint64_t cid = 0;
            auto [end, ec] = std::from_chars(id_str.data(), id_str.data() + id_str.size(), cid);
            if (id_str.empty() || id_str.contains('/') || ec != std::errc{} || end != id_str.data() + id_str.size() || !cid)
                return with_cors(json_error(400, "Bad Request", "invalid-id", "expected numeric connection id"));
            auto snap = fetch(SnapshotFields::connections, cid);
            auto it = std::ranges::find(snap.connections, cid, &ConnectionMetric::id);
            if (it == snap.connections.end())
                return with_cors(json_error(404, "Not Found", "unknown-connection", "connection not found"));
            return with_cors(build_http_response(200, "OK", "application/json", render_connection_detail_json(*it)));
        }
        if (method == "GET" && path == "/v1/logs") {
            auto owned = build_log_command_args(query);
            if (!owned) return with_cors(json_error(400, "Bad Request", owned.error(), "malformed query parameter"));
            std::vector<std::string_view> args;
            args.reserve(owned->size());
            for (auto const& s : *owned) args.emplace_back(s);
            auto res = command(args);
            if (!res) return with_cors(json_error(400, "Bad Request", res.error(), res.error()));
            return with_cors(build_http_response(200, "OK", "application/json", render_logs_json(*res)));
        }
        if (method == "GET" && path == "/v1/diagnostics")
            return with_cors(build_http_response(200, "OK", "application/json",
                render_diagnostics_json(fetch(SnapshotFields::meta | SnapshotFields::listeners))));
        if (method == "GET" && path == "/v1/events") {
            std::string_view cursor = find_query_param_raw(query, "cursor").value_or("0");
            std::array<std::string_view, 2> args{"events", cursor};
            auto res = command(args);
            if (!res) return with_cors(json_error(400, "Bad Request", res.error(), res.error()));
            return with_cors(build_http_response(200, "OK", "application/json", render_events_json(*res)));
        }
        if (method == "GET" && path == "/metrics") {
            if (!metrics_enabled_ || !metrics::available())
                return with_cors(json_error(404, "Not Found", "metrics-disabled", "OpenMetrics endpoint is disabled"));
            return with_cors(build_http_response(200, "OK",
                "application/openmetrics-text; version=1.0.0; charset=utf-8",
                metrics::render_openmetrics(fetch(SnapshotFields::meta | SnapshotFields::listeners | SnapshotFields::groups))));
        }
        if (method == "PUT" && path == "/v1/mode") {
            auto mode = extract_json_string(body, "mode");
            auto outbound = extract_json_string(body, "outbound");
            if (!mode || mode->empty())
                return with_cors(json_error(400, "Bad Request", "invalid-body", "expected {\"mode\":\"...\"}"));
            std::expected<std::string, std::string> res;
            if (outbound && !outbound->empty()) {
                std::array<std::string_view, 3> args{"mode", *mode, *outbound};
                res = command(args);
            } else {
                std::array<std::string_view, 2> args{"mode", *mode};
                res = command(args);
            }
            if (!res) {
                int code = res.error() == "invalid-mode" ? 400 : (res.error() == "unknown-outbound" ? 404 : 409);
                return with_cors(json_error(code, code == 400 ? "Bad Request" : (code == 404 ? "Not Found" : "Conflict"),
                    res.error(), res.error()));
            }
            return with_cors(build_http_response(200, "OK", "application/json", render_mode_json(fetch(SnapshotFields::meta))));
        }
        if (auto raw_tag = parse_group_select_tag(method, path))
            return with_cors(handle_group_select(*raw_tag, body, fetch, command));
        if (method == "POST" && path == "/v1/log-level") {
            auto level = extract_json_string(body, "level");
            auto domain = extract_json_string(body, "domain").value_or("global");
            if (!level || level->empty() || domain.empty())
                return with_cors(json_error(400, "Bad Request", "invalid-body", "expected {\"level\":\"...\"}"));
            std::array<std::string_view, 3> args{"log-level", domain, *level};
            auto res = command(args);
            if (!res) return with_cors(json_error(400, "Bad Request", "invalid-log-level", res.error()));
            return with_cors(build_http_response(200, "OK", "application/json",
                std::format("{{\"domain\":{},\"level\":{}}}\n", json_escape(domain), json_escape(*level))));
        }
        if (method == "POST" && path == "/v1/reload")
            return with_cors(handle_http_reload(command));
        if (method == "POST" && path == "/v1/cache/fakeip/flush")
            return with_cors(handle_fakeip_flush(command));
        if (method == "POST" && path == "/v1/state/clear-cache")
            return with_cors(handle_clear_cache(query, body, command));
        if (method == "POST" && path == "/v1/network-change") {
            auto gen = extract_json_string(body, "generation");
            std::expected<std::string, std::string> res;
            if (gen && !gen->empty()) {
                std::array<std::string_view, 2> args{"network-change", *gen};
                res = command(args);
            } else {
                std::array<std::string_view, 1> args{"network-change"};
                res = command(args);
            }
            if (!res) return with_cors(json_error(409, "Conflict", res.error(), res.error()));
            return with_cors(build_http_response(200, "OK", "application/json",
                std::format("{{\"accepted\":true,\"detail\":{}}}\n", json_escape(*res))));
        }
        if (is_outbound_probe_route(method, path))
            return with_cors(handle_direct_outbound_probe(path, body, command));
        if (method == "POST" && path.size() > 17 && path.starts_with("/v1/groups/") && path.ends_with("/probe")) {
            auto raw_tag = path.substr(11, path.size() - 17);
            auto tag = url_decode_once(raw_tag);
            if (!tag || tag->empty())
                return with_cors(json_error(400, "Bad Request", "invalid-group", "expected group name"));
            std::array<std::string_view, 2> args{"probe", *tag};
            auto res = command(args);
            if (!res) {
                int code = res.error() == "unknown-group" ? 404 : 409;
                return with_cors(json_error(code, code == 404 ? "Not Found" : "Conflict", res.error(), res.error()));
            }
            return with_cors(build_http_response(202, "Accepted", "application/json",
                std::format("{{\"group\":{},\"probe\":\"triggered\",\"state\":\"pending\",\"operation_id\":{}}}\n",
                    json_escape(*tag), json_escape(wire_kv(*res, "id")))));
        }
        if (method == "DELETE" && path == "/v1/connections") {
            std::array<std::string_view, 1> args{"close-all"};
            auto res = command(args);
            if (!res) return with_cors(json_error(409, "Conflict", res.error(), res.error()));
            std::string_view count = "0";
            if (res->starts_with("closed=")) {
                count = std::string_view(*res).substr(7);
                while (!count.empty() && (count.back() == '\n' || count.back() == '\r')) count.remove_suffix(1);
            }
            return with_cors(build_http_response(200, "OK", "application/json",
                std::format("{{\"closed\":{}}}\n", count.empty() ? "0" : count)));
        }
        if (method == "DELETE" && path.starts_with("/v1/connections/")) {
            auto id = path.substr(16);
            if (id.empty() || id.contains('/'))
                return with_cors(json_error(400, "Bad Request", "invalid-id", "expected numeric connection id"));
            std::array<std::string_view, 2> args{"close-any", id};
            auto res = command(args);
            if (!res) {
                int code = res.error() == "unknown-connection" ? 404 : (res.error() == "invalid-id" ? 400 : 409);
                return with_cors(json_error(code, code == 404 ? "Not Found" : (code == 400 ? "Bad Request" : "Conflict"),
                    res.error(), res.error()));
            }
            return with_cors(build_http_response(200, "OK", "application/json",
                std::format("{{\"id\":{},\"closed\":true}}\n", json_escape(id))));
        }
        return with_cors(json_error(404, "Not Found", "not-found", "unknown control endpoint"));
    }

    HttpControlServer::HttpControlServer() = default;
    HttpControlServer::~HttpControlServer() { stop(); }
    HttpControlServer::HttpControlServer(HttpControlServer&& other) noexcept
        : listen_fd_(std::move(other.listen_fd_)), metrics_enabled_(std::exchange(other.metrics_enabled_, false)),
          ssmapi_enabled_(std::exchange(other.ssmapi_enabled_, false)), dashboard_embedded_(std::exchange(other.dashboard_embedded_, false)),
          ssmapi_prefix_(std::move(other.ssmapi_prefix_)), listen_host_(std::move(other.listen_host_)), ssmapi_(std::move(other.ssmapi_)),
          dashboard_root_(std::move(other.dashboard_root_)), token_(std::move(other.token_)),
          cors_allow_origins_(std::move(other.cors_allow_origins_)), peers_(std::move(other.peers_)),
          ws_peers_(std::move(other.ws_peers_)), authorized_(std::exchange(other.authorized_, 0)),
          unauthorized_(std::exchange(other.unauthorized_, 0)), expired_(std::exchange(other.expired_, 0)),
          max_page_(other.max_page_), max_total_out_(other.max_total_out_), max_peer_out_(other.max_peer_out_) {}

    auto HttpControlServer::operator=(HttpControlServer&& other) noexcept -> HttpControlServer& {
        if (this != &other) {
            stop();
            listen_fd_ = std::move(other.listen_fd_);
            metrics_enabled_ = std::exchange(other.metrics_enabled_, false);
            ssmapi_enabled_ = std::exchange(other.ssmapi_enabled_, false);
            dashboard_embedded_ = std::exchange(other.dashboard_embedded_, false);
            ssmapi_prefix_ = std::move(other.ssmapi_prefix_); listen_host_ = std::move(other.listen_host_);
            ssmapi_ = std::move(other.ssmapi_); dashboard_root_ = std::move(other.dashboard_root_);
            token_ = std::move(other.token_); cors_allow_origins_ = std::move(other.cors_allow_origins_);
            peers_ = std::move(other.peers_); ws_peers_ = std::move(other.ws_peers_);
            authorized_ = std::exchange(other.authorized_, 0); unauthorized_ = std::exchange(other.unauthorized_, 0);
            expired_ = std::exchange(other.expired_, 0);
            max_page_ = other.max_page_; max_total_out_ = other.max_total_out_; max_peer_out_ = other.max_peer_out_;
        }
        return *this;
    }

    auto HttpControlServer::active(this HttpControlServer const& self) noexcept -> bool { return self.listen_fd_.valid(); }

    auto HttpControlServer::start(this HttpControlServer& self, config::ControlHttpConfig const& cfg)
        -> std::expected<void, std::string> {
        if (cfg.metrics && !metrics::available())
            return std::unexpected("metrics-openmetrics feature is not enabled in this build");
        HttpControlServer next;
        next.metrics_enabled_ = cfg.metrics;
        next.max_page_ = cfg.max_connections_per_page; next.max_total_out_ = cfg.max_total_out_bytes; next.max_peer_out_ = cfg.max_peer_out_bytes;
        next.cors_allow_origins_ = cfg.cors_allow_origins;
        if (!cfg.dashboard_root.empty()) {
            if (cfg.dashboard_root == "embedded") {
                if (!has_embedded_dashboard())
                    return std::unexpected("control dashboard-root=\"embedded\" is unavailable in this build");
                next.dashboard_embedded_ = true;
            } else {
                auto root = init_dashboard_root(cfg.dashboard_root);
                if (!root) return std::unexpected(std::move(root.error()));
                next.dashboard_root_ = std::move(*root);
            }
        }
        if (!cfg.bearer_token_file.empty()) {
            auto secret = rulefile::read_private_file(cfg.bearer_token_file);
            if (!secret) return std::unexpected("control bearer-token-file: " + secret.error());
            auto raw = secret->bytes();
            std::string_view view(raw.data(), raw.size());
            while (!view.empty() && (view.back() == '\n' || view.back() == '\r')) view.remove_suffix(1);
            if (view.size() < 16 || view.size() > 512)
                return std::unexpected("control bearer token must be 16..512 bytes");
            next.token_.assign(reinterpret_cast<std::uint8_t const*>(view.data()),
                reinterpret_cast<std::uint8_t const*>(view.data()) + view.size());
        }
        auto parsed_ip = platform::parse_ip_address(cfg.host);
        if (!parsed_ip || (parsed_ip->size == 16) != cfg.ipv6)
            return std::unexpected("control http invalid listen address");
        auto sock = create_listen_socket(cfg.ipv6, *parsed_ip, cfg.port);
        if (!sock) return std::unexpected(sock.error());
        next.listen_fd_ = std::move(*sock);
        next.listen_host_ = cfg.host;
        self = std::move(next);
        return {};
    }

    auto HttpControlServer::configure_ssmapi(this HttpControlServer& self, bool enabled,
        std::string prefix, std::string cache_path, std::uint32_t cache_save_interval_ms) -> std::expected<void, std::string> {
        if (!enabled) { self.ssmapi_enabled_ = false; return {}; }
        if (!ssmapi_available()) return std::unexpected("ssmapi feature is not enabled in this build");
        if (prefix.empty()) prefix = "/ssmapi";
        while (prefix.size() > 1 && prefix.back() == '/') prefix.pop_back();
        if (prefix == "/" || !prefix.starts_with('/'))
            return std::unexpected("ssmapi prefix must be a non-root absolute path starting with '/'");
        if (auto ok = self.ssmapi_.configure_cache(std::move(cache_path), cache_save_interval_ms); !ok) return ok;
        self.ssmapi_enabled_ = true;
        self.ssmapi_prefix_ = std::move(prefix);
        return {};
    }

    auto HttpControlServer::handle_direct_http_for_test(this HttpControlServer& self, std::string_view raw,
        SnapshotBuilder snapshot, CommandHandler command) -> std::string {
        return self.handle_direct_http_for_test(raw,
            [&](SnapshotFields, std::optional<std::uint64_t>) { return snapshot(); }, command);
    }

    auto HttpControlServer::handle_direct_http_for_test(this HttpControlServer& self, std::string_view raw,
        ScopedSnapshotBuilder snapshot, CommandHandler command) -> std::string {
        return self.handle_request(raw, snapshot, command);
    }

    auto HttpControlServer::poll(this HttpControlServer& self, ScopedSnapshotBuilder snapshot, CommandHandler command) -> void {
        if (!self.listen_fd_.valid()) return;
        if (self.ssmapi_enabled_) self.ssmapi_.maybe_save_cache();
        auto now = StreamClock::now();
        auto fetch = [&](SnapshotFields f, std::optional<std::uint64_t> cid) -> ControlSnapshot {
            return self.fetch_snapshot(snapshot, f, cid);
        };

        while (self.peers_.size() < kMaxPeers) {
            auto c = accept_nonblocking(self.listen_fd_);
            if (!c.valid()) break;
            Peer peer{};
            peer.fd = std::move(c);
            peer.deadline = now + kPeerTimeout;
            self.peers_.push_back(std::move(peer));
        }

        for (auto it = self.peers_.begin(); it != self.peers_.end();) {
            if (now >= it->deadline) { cleanse_string(it->in); ++self.expired_; it = self.peers_.erase(it); continue; }
            bool done = false;
            if (!it->writing && !it->has_pending_probe() && !it->has_pending_dns_query()) {
                char buf[2048];
                std::size_t n = 0;
                auto status = recv_nonblocking(it->fd, buf, n);
                if (status == SocketIoStatus::ok) {
                    if (it->in.size() + n > kMaxRequestBytes) {
                        crypto::cleanse({reinterpret_cast<std::uint8_t*>(buf), n});
                        cleanse_string(it->in);
                        it->out = json_error(413, "Payload Too Large", "request-too-large", "request exceeds 64 KiB");
                        it->writing = true;
                    } else {
                        it->in.append(buf, n);
                        crypto::cleanse({reinterpret_cast<std::uint8_t*>(buf), n});
                        if (auto hdr_end = it->in.find("\r\n\r\n"); hdr_end != std::string::npos) {
                            auto content_len = parse_content_length(std::string_view(it->in).substr(0, hdr_end));
                            if (!content_len) { cleanse_string(it->in); it->out = json_error(400, "Bad Request", "invalid-content-length", "malformed Content-Length"); it->writing = true; }
                            else if (*content_len > 64 * 1024) { cleanse_string(it->in); it->out = json_error(413, "Payload Too Large", "body-too-large", "body exceeds 64 KiB"); it->writing = true; }
                            else if (it->in.size() >= hdr_end + 4 + *content_len) {
                                auto raw_req = std::string_view(it->in).substr(0, hdr_end + 4 + *content_len);
                                auto req = parse_http_request_head(raw_req, hdr_end);
                                std::optional<std::string_view> mc;
                                if (req.valid) {
                                    mc = match_cors_origin(self.cors_allow_origins_, extract_header_value(req.headers, "origin"));
                                    if (mc) it->cors_origin = std::string(*mc);
                                }
                                auto guard_err = req.valid ? check_api_browser_guards(req, self.listen_host_, self.cors_allow_origins_, mc) : std::nullopt;
                                if (guard_err) {
                                    it->out = std::move(*guard_err);
                                    it->writing = true;
                                } else if (req.valid && req.path == "/v1/ws") {
                                    done = try_upgrade_ws_peer(*it, req, hdr_end, *content_len, self.ws_peers_,
                                        self.token_, self.cors_allow_origins_, now, self.authorized_, self.unauthorized_, self.max_peer_out_, self.max_page_);
                                } else {
                                    auto skind = req.valid ? detect_stream_kind(req.method, req.path, req.query) : StreamKind::none;
                                    if (skind != StreamKind::none) {
                                        if (!self.check_auth(req.headers, req.query)) {
                                            it->out = inject_cors_headers(json_error(401, "Unauthorized", "unauthorized", "missing or invalid bearer token"), it->cors_origin);
                                            it->writing = true;
                                        } else if (skind == StreamKind::logs && !build_log_command_args(req.query)) {
                                            it->out = inject_cors_headers(json_error(400, "Bad Request", "invalid-query", "malformed query parameter"), it->cors_origin);
                                            it->writing = true;
                                        } else setup_sse_peer(*it, skind, req.query, now, fetch, self.max_peer_out_, self.max_page_);
                                    } else if (req.valid && is_outbound_probe_route(req.method, req.path)) {
                                        if (!self.check_auth(req.headers, req.query)) {
                                            it->out = inject_cors_headers(json_error(401, "Unauthorized", "unauthorized", "missing or invalid bearer token"), it->cors_origin);
                                            it->writing = true;
                                        } else start_deferred_probe(*it, req.path, req.body, now, command);
                                    } else if (req.valid && req.method == "GET" && req.path == "/v1/dns/query") {
                                        if (!self.check_auth(req.headers, req.query)) {
                                            it->out = inject_cors_headers(json_error(401, "Unauthorized", "unauthorized", "missing or invalid bearer token"), it->cors_origin);
                                            it->writing = true;
                                        } else start_deferred_dns_query(*it, req.query, now, command);
                                    } else {
                                        it->out = self.handle_request(raw_req, snapshot, command);
                                        if (self.max_peer_out_ > 0 && it->out.size() > self.max_peer_out_)
                                            it->out = inject_cors_headers(json_error(500, "Internal Server Error", "reply-too-large", "reply cap"), it->cors_origin);
                                        it->writing = true;
                                    }
                                }
                                cleanse_string(it->in);
                            }
                        }
                    }
                } else if (status == SocketIoStatus::closed) {
                    cleanse_string(it->in);
                    done = true;
                }
            }
            if (!done && it->has_pending_probe() && now >= it->next_stream_poll) poll_deferred_probe(*it, now, command);
            if (!done && it->has_pending_dns_query() && now >= it->next_stream_poll) poll_deferred_dns_query(*it, now, command);
            if (!done && it->is_streaming() && it->out_offset >= it->out.size() && now >= it->next_stream_poll)
                tick_sse_peer(*it, now, fetch, command, self.max_peer_out_, self.max_page_);
            if (!done && it->writing) done = flush_peer_writes(*it, now);
            if (done) { cleanse_string(it->in); it = self.peers_.erase(it); } else ++it;
        }
        poll_ws_peers(self.ws_peers_, self.token_, now, fetch, command, self.authorized_, self.unauthorized_, self.expired_);
        auto queued = [](auto const& x) noexcept { return x.out.size() > x.out_offset ? x.out.size() - x.out_offset : 0; };
        if (self.max_total_out_ > 0) for (;;) {
            std::size_t sum = 0;
            for (auto const& p : self.peers_) sum += queued(p);
            for (auto const& w : self.ws_peers_) sum += queued(w);
            if (sum <= self.max_total_out_) break;
            auto mp = std::ranges::max_element(self.peers_, {}, queued);
            auto mw = std::ranges::max_element(self.ws_peers_, {}, queued);
            std::size_t pb = mp != self.peers_.end() ? queued(*mp) : 0, wb = mw != self.ws_peers_.end() ? queued(*mw) : 0;
            if (!pb && !wb) break;
            if (pb >= wb) { cleanse_string(mp->in); self.peers_.erase(mp); }
            else { cleanse_string(mw->in); cleanse_string(mw->frag_buf); self.ws_peers_.erase(mw); }
        }
    }

    auto HttpControlServer::listen_native_fd(this HttpControlServer const& self) noexcept -> int { return pollable_fd(self.listen_fd_); }
    auto HttpControlServer::next_poll_delay(this HttpControlServer const& self) noexcept -> std::optional<std::chrono::milliseconds> {
        if (!self.listen_fd_.valid()) return std::nullopt;
        auto now = StreamClock::now();
        auto d1 = compute_peers_poll_delay(self.peers_, now), d2 = compute_ws_peers_poll_delay(self.ws_peers_, now);
        return (d1 && d2) ? std::optional(std::min(*d1, *d2)) : (d1 ? d1 : d2);
    }

    auto HttpControlServer::attach_ssmapi_users(this HttpControlServer& self,
        std::shared_ptr<relay::ShadowsocksUserDirectory> users) noexcept -> void { self.ssmapi_.attach_users(std::move(users)); }

    auto HttpControlServer::stop(this HttpControlServer& self) noexcept -> void {
        self.listen_fd_.close();
        for (auto& p : self.peers_) cleanse_string(p.in);
        for (auto& w : self.ws_peers_) { cleanse_string(w.in); cleanse_string(w.frag_buf); }
        self.peers_.clear(); self.ws_peers_.clear(); self.listen_host_.clear();
        if (!self.token_.empty()) { crypto::cleanse(self.token_); self.token_.clear(); }
        self.cors_allow_origins_.clear(); self.dashboard_root_.clear();
        self.dashboard_embedded_ = false; self.metrics_enabled_ = false; self.ssmapi_enabled_ = false;
        self.ssmapi_prefix_.clear(); self.ssmapi_ = SsmApiBridge{};
        self.authorized_ = 0; self.unauthorized_ = 0; self.expired_ = 0;
        self.max_page_ = 4096; self.max_total_out_ = kDefaultMaxTotalOutBytes; self.max_peer_out_ = 16ull * 1024u * 1024u;
    }
}
