void test_control_snapshots() {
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

    WsPeer peer{};
    std::vector<SnapshotFields> requested;
    auto fetch = [&](SnapshotFields fields, std::optional<std::uint64_t>) {
        requested.push_back(fields);
        return snap;
    };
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
    for (std::size_t n : {125, 126, 65535, 65536}) {
        std::string data(n - 2, 'x');
        WsPeer output{};
        auto expected = encode_ws_frame(1, "[" + data + "]");
        output.max_out_bytes = expected.size();
        queue_ws_text(output, "[", data, "]");
        require(output.out == expected && !output.closing, "split payload fits exact WS budget");
        queue_ws_text(output, "x");
        require(output.out == expected && output.closing, "over-budget frame appends no bytes");
    }
}
