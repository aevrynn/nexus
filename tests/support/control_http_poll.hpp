#pragma once

auto test_171b_control_http_lazy_and_ws() -> void {
    control_api::HttpControlServer http;
    require(http.start(config::ControlHttpConfig{.host = "127.0.0.1", .port = 0, .metrics = metrics::available(),
        .cors_allow_origins = {"https://ui.example"}}).has_value(), "http start");
    int lfd = http.listen_native_fd();
    require(lfd >= 0, "listen_native_fd >= 0");
    require(!http.next_poll_delay().has_value(), "idle next_poll_delay nullopt");

    sockaddr_in addr{}; socklen_t len = sizeof(addr);
    require(::getsockname(lfd, reinterpret_cast<sockaddr*>(&addr), &len) == 0, "getsockname http");
    require(ntohs(addr.sin_port) != 0, "assigned HTTP port");

    struct Tracker {
        int calls = 0;
        control_api::SnapshotFields last_fields{};
        std::optional<std::uint64_t> last_cid{};
    } tracker;

    auto build = [&](control_api::SnapshotFields fields, std::optional<std::uint64_t> cid) {
        ++tracker.calls;
        tracker.last_fields = fields;
        tracker.last_cid = cid;
        control_api::ControlSnapshot snap;
        snap.instance = "test";
        snap.route_mode = "global";
        snap.tun_tcp_resets.front() = 17;
        if (control_api::has_field(fields, control_api::SnapshotFields::metrics)) {
            snap.listeners.push_back({.index = 7, .active_sessions = 3, .upload_bytes = 123});
            snap.endpoint_traffic = control_api::ListenerMetric{.download_bytes = 55};
            snap.groups.push_back({.name = "g\"x", .mode = "url-test", .manual_override = true, .members_up = 2});
        }
        if (control_api::has_field(fields, control_api::SnapshotFields::outbound_traffic))
            snap.outbound_traffic = {{"", 4, 5}, {"a\"b", 6, 7}};
        snap.connections.push_back(control_api::ConnectionMetric{
            .id = 200, .listener = 0, .protocol = "redirect", .destination_port = 443, .upload_bytes = 112,
            .direct_upload_bytes = 112, .target = "1.1.1.1:443", .can_close = true, .upload_only = true
        });
        return snap;
    };
    auto cmd = [&](std::span<std::string_view const> args) -> std::expected<std::string, std::string> {
        if (!args.empty() && args[0] == "logs") return R"({"entries":[]})";
        return "ok";
    };

    auto direct = [&](std::string_view req) { return http.handle_direct_http_for_test(req, build, cmd); };
    require(direct("GET /v1/logs HTTP/1.1\r\nHost: evil.example\r\n\r\n").starts_with("HTTP/1.1 403"), "disallowed Host rejected 403");
    require(direct("GET /v1/logs HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").starts_with("HTTP/1.1 200") && tracker.calls == 0, "/v1/logs 0 snaps");
    require(direct("POST /v1/reload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n").starts_with("HTTP/1.1 202") && tracker.calls == 0, "/v1/reload 0 snaps");
    require(direct("DELETE /v1/connections/123 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").starts_with("HTTP/1.1 200") && tracker.calls == 0, "DELETE conn 0 snaps");
    require(direct("PUT /v1/groups/auto HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"member\":\"a\"}").starts_with("HTTP/1.1 200") && tracker.calls == 0, "PUT group 0 snaps");

    auto mode_rep = direct("PUT /v1/mode HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{\"mode\":\"global\"}");
    require(mode_rep.starts_with("HTTP/1.1 200") && tracker.calls == 1, "PUT /v1/mode 1 snap after cmd");

    auto conn_rep = direct("GET /v1/connections/200 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    require(conn_rep.starts_with("HTTP/1.1 200") && tracker.last_cid == std::optional<std::uint64_t>{200} && conn_rep.contains("\"id\":\"200\""), "GET /v1/connections/200 exact id");

    require(conn_rep.contains("\"upload_only\":true"), "waiting for first download visible in connection details");
    using Fields = control_api::SnapshotFields;
    auto before_groups = tracker.calls;
    auto groups = direct("GET /v1/groups HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://ui.example\r\n\r\n");
    require(groups.starts_with("HTTP/1.1 200") && tracker.calls == before_groups + 1 &&
        tracker.last_fields == (Fields::groups | Fields::endpoints) &&
        groups.contains("Access-Control-Allow-Origin: https://ui.example\r\n") &&
        groups.find("Access-Control-Allow-Origin:") == groups.rfind("Access-Control-Allow-Origin:"),
        "group request only captures details once and emits a single CORS header");
    auto by_tag = direct("GET /v1/traffic/outbounds HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    require(tracker.last_fields == Fields::outbound_traffic &&
        by_tag.contains(R"({"tag":null,"upload_bytes":"4","download_bytes":"5"},{"tag":"a\"b","upload_bytes":"6","download_bytes":"7"})"),
        "traffic tags use null or escaped strings and counters remain decimal strings");
    auto diag = direct("GET /v1/diagnostics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    require(tracker.last_fields == (Fields::diagnostics | Fields::listeners) &&
        diag.contains(R"("tun_tcp_resets":{"quota":17,)"), "local reset counters without a full status snapshot");
    auto scrape = direct("GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    if (metrics::available()) {
        require(tracker.last_fields == (Fields::listeners | Fields::metrics) &&
            scrape.contains("nexus_tun_tcp_resets_total{reason=\"quota\"} 17\n") &&
            scrape.contains("nexus_active_sessions{listener=\"7\"} 3\n") &&
            scrape.contains("nexus_traffic_upload_bytes_total{listener=\"7\"} 123\n") &&
            scrape.contains("nexus_traffic_download_bytes_total{listener=\"endpoint\"} 55\n") &&
            scrape.contains(R"(nexus_outbound_group_members_up{group="g\"x",mode="url-test"} 2)") &&
            scrape.contains(R"(nexus_outbound_group_override{group="g\"x",mode="url-test"} 1)") &&
            scrape.ends_with("# EOF\n"), "OpenMetrics includes listener and group aggregates");
    } else require(scrape.starts_with("HTTP/1.1 404"), "disabled OpenMetrics");

    // Live WS peer makes next_poll_delay bounded non-nullopt.
    Fd ws(::socket(AF_INET, SOCK_STREAM, 0));
    require(ws.fd >= 0 && ::connect(ws.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "ws connect");
    constexpr std::string_view ws_req =
        "GET /v1/ws HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    require(::send(ws.fd, ws_req.data(), ws_req.size(), 0) == static_cast<ssize_t>(ws_req.size()), "send WS request");
    constexpr std::string_view prefix = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket";
    std::array<char, prefix.size()> response{};
    std::size_t received = 0;
    auto deadline = std::chrono::steady_clock::now() + 1s;
    require(wait_readable(lfd, deadline) > 0, "WS client waiting to be accepted");
    while (received < response.size()) {
        http.poll(build, cmd);
        auto delay = http.next_poll_delay();
        require(delay && *delay > 0ms && *delay <= 100ms, "WS peer gives bounded next_poll_delay");
        auto now = std::chrono::steady_clock::now();
        require(now < deadline, "WS response deadline");
        auto ready = wait_readable(ws.fd, std::min(deadline, now + *delay));
        require(ready >= 0, "poll WS client");
        if (!ready) continue;
        auto n = ::recv(ws.fd, response.data() + received, response.size() - received, MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        require(n > 0, "read WS headers");
        received += static_cast<std::size_t>(n);
    }
    require(std::string_view(response.data(), received) == prefix, "WS headers received");
    http.stop();
    require(!http.active() && http.listen_native_fd() < 0, "http stop clears fd");
}
