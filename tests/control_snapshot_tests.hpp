void test_control_snapshots() {
    constexpr std::string_view head = "POST /v1/mode?tag=x HTTP/1.1\r\nHost: x\r\nContent-Length: 2048\r\n\r\n";
    for (std::size_t split = 0; split <= head.size(); ++split) {
        RequestFraming framing;
        std::string input(head.substr(0, split));
        require(framing.update(input, 0) == RequestStatus::incomplete, "partial request");
        input.append(head.substr(split)).append(512, 'x');
        require(framing.update(input, split) == RequestStatus::incomplete, "request body in progress");
        auto previous = input.size();
        input.append(1536, 'x').append("extra");
        require(framing.update(input, previous) == RequestStatus::ready &&
            framing.request_size == head.size() + 2048, "framing stops at the declared body length");
        auto req = parse_http_request_head(std::string_view(input).substr(0, framing.request_size), framing.header_end);
        require(req.valid && req.target == "/v1/mode?tag=x" && req.path == "/v1/mode" && req.query == "tag=x" &&
            req.body.size() == 2048 && req.body.back() == 'x', "request views refer to the complete buffer");
    }
    require(RequestFraming{}.update("POST / HTTP/1.1\r\nContent-Length: 65537\r\n\r\n", 0) == RequestStatus::too_large &&
        RequestFraming{}.update("POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", 0) ==
            RequestStatus::invalid_length, "rejected lengths do not await the body");

    auto const max_id = std::numeric_limits<std::uint64_t>::max();
    ControlSnapshot snap{};
    snap.connections = {{.id = max_id}, {.id = 3}, {.id = 7}, {.id = 1}};
    auto& row = snap.connections[1];
    row.target = "host\"\\\n\xff";
    row.outbound_display_name = "香港";
    row.download_bytes = max_id;
    row.source_uid = 0;
    auto detail = render_connection_detail_json(row);
    require(is_valid_json_object(detail) && detail.contains(R"("target":"host\"\\\n\ufffd")") &&
        detail.contains(R"("download_bytes":"18446744073709551615")") && detail.contains(R"("source_uid":0)") &&
        detail.contains("香港") && !detail.contains("process_path"), "escaped connection detail and numeric widths");
    auto page = render_connections_json(snap, 1, 2);
    detail.pop_back();
    require(is_valid_json_object(page) && page.contains(detail) && page.contains(R"("id":"7")") &&
        page.ends_with("\"total_active\":4,\"next_cursor\":\"7\"}\n"), "page sorted after exclusive cursor");
    auto last = render_connections_json(snap, 7, 2);
    require(last.contains(R"("id":"18446744073709551615")") && !last.contains("next_cursor"), "last page");
    require(render_connections_json(snap, max_id) == "{\"connections\":[],\"total_active\":4}\n", "end cursor");
    require(render_connections_json(snap, {}, {}, 0).starts_with(R"({"connections":[{"id":"18446744073709551615")"),
        "unbounded output keeps input order");

    ControlSnapshot outbounds;
    auto& group = outbounds.groups.emplace_back();
    group.name = "g\"";
    group.mode = "selector";
    group.selected = "A";
    group.selected_udp = "B";
    group.selected_udp_display_name = "香港";
    group.members.push_back({.name = "A", .state = "up", .latency_ms = 0, .ewma_ms = 1, .last_status = 204,
        .breaker_open = true, .type = "snell", .protocol = "snell", .kind = "outbound", .version = 6});
    group.members.push_back({.name = "B", .state = "unknown", .kind = "endpoint", .system = false});
    auto groups = render_outbounds_response_json(outbounds);
    require(is_valid_json_object(groups) && !groups.contains("endpoints") &&
        groups.contains(R"("name":"g\"")") && groups.contains(R"("selected_udp":"B","selected_udp_display_name":"香港")") &&
        groups.contains(R"("version":6,"latency_ms":0,"ewma_ms":1,"last_status":204,"breaker_open":true)") &&
        groups.contains(R"("kind":"endpoint","system":false)"), "group JSON preserves zero and false optionals");
    outbounds.endpoints.push_back({.name = "B", .type = "wireguard", .state = "running", .peers = 0,
        .addresses = {"first\naddress", "second"}});
    auto endpoints = render_endpoints_json(outbounds);
    auto combined = render_outbounds_response_json(outbounds);
    require(is_valid_json_object(endpoints) && is_valid_json_object(combined) &&
        endpoints.contains(R"("peers":0,"addresses":["first\naddress","second"])") &&
        endpoints.contains(R"("endpoints":)") && combined.ends_with(endpoints.substr(endpoints.find(R"("endpoints":)"))), "standalone and group endpoint objects match");

    auto peer = make_peer();
    std::vector<SnapshotFields> requested;
    auto fetch = [&](SnapshotFields fields, std::optional<std::uint64_t>) {
        requested.push_back(fields);
        return snap;
    };
    require(!parse_log_query("tail=1&since=0") && !parse_log_query("limit=%XZ"), "reject malformed log queries");
    auto logs = parse_log_query("since=42&limit=5&level=info&search=%252F");
    require(logs && logs->args == std::vector<std::string>{"since=42", "level=info", "search=%2F", "limit=5"},
        "decode REST log filters once");
    push_ws_snapshots(peer, kWsChanConnections | kWsChanMetrics, fetch);
    require(requested.size() == 1 && requested.front() ==
        (SnapshotFields::meta | SnapshotFields::listeners | SnapshotFields::connections), "one snapshot for both channels");
    auto first = pop_server_frame(peer.out);
    auto second = pop_server_frame(peer.out);
    require(first && first->payload.starts_with(R"({"type":"connections","data":)") && is_valid_json_object(first->payload)
        && second && second->payload.starts_with(R"({"type":"metrics","data":)") && is_valid_json_object(second->payload),
        "separate WS envelopes from a shared snapshot");
    push_ws_snapshots(peer, kWsChanMetrics, fetch);
    require(requested.size() == 2 && requested.back() == (SnapshotFields::meta | SnapshotFields::listeners),
        "metrics do not collect connection rows");
    auto endpoint_peer = make_peer();
    snap.endpoints = outbounds.endpoints;
    snap.instance = "test";
    snap.control_generation = 42;
    push_ws_snapshots(endpoint_peer, kWsChanEndpoints, fetch);
    auto frame = pop_server_frame(endpoint_peer.out);
    require(requested.back() == SnapshotFields::endpoints && frame &&
        frame->payload == R"({"type":"endpoints","data":)" + ws_strip_trailing_nl(render_endpoints_json(snap)) + "}",
        "endpoint subscription sends a complete REST snapshot");
    push_ws_snapshots(endpoint_peer, kWsChanEndpoints, fetch);
    require(endpoint_peer.out.empty(), "unchanged endpoint snapshot is suppressed");
    ++snap.control_generation;
    push_ws_snapshots(endpoint_peer, kWsChanEndpoints, fetch);
    auto changed = pop_server_frame(endpoint_peer.out);
    require(changed && changed->payload.contains(R"("control_generation":"43")"), "new generation invalidates endpoint identity");
    for (std::size_t n : {125, 126, 65535, 65536}) {
        std::string data(n - 2, 'x');
        auto output = make_peer();
        output.max_out_bytes = n + (n < 126 ? 2 : n <= 65535 ? 4 : 10);
        queue_ws_text(output, "[", data, "]");
        auto wire = output.out;
        auto frame = pop_server_frame(wire);
        require(frame && frame->opcode == 1 && frame->payload == "[" + data + "]" && wire.empty() &&
            output.out.size() == output.max_out_bytes && !output.closing, "split payload fits exact WS budget");
        auto before = output.out;
        queue_ws_text(output, "x");
        require(output.out == before && output.closing, "over-budget frame appends no bytes");
    }
}
