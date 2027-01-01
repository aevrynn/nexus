// Local-stream fixture for WebSocket upgrade and early-data handling.
#pragma once

struct WsTestLower {
    net::SocketByteStream<io::local_stream_socket> sock;
    std::vector<std::uint8_t> prefetched;
    std::size_t prefetched_pos = 0;
    std::string tx_capture;
    bool capture_tx = false;
    explicit WsTestLower(io::local_stream_socket& s, bool cap = false) noexcept : sock(s), capture_tx(cap) {}
    auto cancel() noexcept -> void { sock.cancel(); }
    auto prepend_owned(std::vector<std::uint8_t>&& bytes) -> bool {
        if (bytes.empty()) return true;
        std::vector<std::uint8_t> merged(std::move(bytes));
        if (prefetched_pos < prefetched.size())
            merged.insert(merged.end(), prefetched.begin() + static_cast<std::ptrdiff_t>(prefetched_pos), prefetched.end());
        prefetched = std::move(merged); prefetched_pos = 0;
        return true;
    }
    auto read(std::span<std::uint8_t> out, websocket::ApplicationDeadline dl = {},
              websocket::ReadTimeoutPolicy = websocket::ReadTimeoutPolicy::cancel_connection)
        -> capy::task<std::expected<std::size_t, websocket::ByteStreamError>> {
        if (prefetched_pos < prefetched.size()) {
            auto n = std::min(out.size(), prefetched.size() - prefetched_pos);
            std::copy_n(prefetched.data() + prefetched_pos, n, out.begin());
            prefetched_pos += n;
            if (prefetched_pos == prefetched.size()) { prefetched.clear(); prefetched_pos = 0; }
            co_return n;
        }
        auto r = co_await sock.read(out, dl);
        if (!r) co_return std::unexpected(r.error() == std::errc::timed_out
            ? websocket::ByteStreamError::timeout : websocket::ByteStreamError::io);
        co_return *r;
    }
    auto send(std::span<std::uint8_t const> data, websocket::ApplicationDeadline dl = {}) -> capy::task<bool> {
        if (capture_tx && tx_capture.size() < 16384)
            tx_capture.append(reinterpret_cast<char const*>(data.data()), std::min<std::size_t>(data.size(), 16384 - tx_capture.size()));
        co_return co_await sock.send(data, dl);
    }
    auto close_output(websocket::ApplicationDeadline dl = {}) -> capy::task<bool> { co_return co_await sock.close_output(dl); }
};
auto ws_client_task(websocket::GenericStream<WsTestLower>& client, httpupgrade::Profile const& prof,
                    std::vector<std::uint8_t> const& payload, bool& ok) -> capy::task<> {
    auto dl = websocket::Clock::now() + 3s;
    if (!co_await client.activate_websocket(prof, dl) || !co_await client.send(payload, dl)) co_return;
    if (!co_await client.close_output(dl) || !co_await client.close_output(dl)) co_return;
    if (co_await client.send(payload, dl)) co_return;
    std::vector<std::uint8_t> echoed; echoed.reserve(payload.size());
    std::array<std::uint8_t, 512> buf{};
    while (echoed.size() < payload.size()) {
        auto r = co_await client.read(buf, dl);
        if (!r || *r == 0) co_return;
        echoed.insert(echoed.end(), buf.begin(), buf.begin() + *r);
    }
    auto eof = co_await client.read(buf, dl);
    ok = eof && !*eof && echoed == payload;
}
auto ws_server_task(websocket::GenericStream<WsTestLower>& server, httpupgrade::Profile const& prof,
                    std::vector<std::uint8_t> const& payload, bool& ok) -> capy::task<> {
    auto dl = websocket::Clock::now() + 3s;
    if (!co_await server.activate_websocket(prof, dl)) co_return;
    std::vector<std::uint8_t> received; received.reserve(payload.size());
    std::array<std::uint8_t, 333> buf{};
    while (received.size() < payload.size()) {
        auto r = co_await server.read(buf, dl);
        if (!r || *r == 0) co_return;
        received.insert(received.end(), buf.begin(), buf.begin() + *r);
    }
    auto eof = co_await server.read(buf, dl);
    if (!eof || *eof || !co_await server.send(received, dl) || !co_await server.close_output(dl)) co_return;
    ok = (received == payload);
}
void run_ws_early_case(std::string_view label, httpupgrade::Profile const& cprof,
                       httpupgrade::Profile const& sprof, std::vector<std::uint8_t> const& payload,
                       std::string_view expected_hdr) {
    auto ctx = io::make_io_context(false);
    io::local_stream_socket cs(ctx), ss(ctx);
    require(!io::connect_pair(cs, ss), "ws connect_pair");
    WsTestLower clower(cs, true), slower(ss, true);
    websocket::GenericStream<WsTestLower> client(clower), server(slower);
    bool c_ok = false, s_ok = false;
    capy::run_async(ctx.get_executor())(ws_client_task(client, cprof, payload, c_ok));
    capy::run_async(ctx.get_executor())(ws_server_task(server, sprof, payload, s_ok));
    ctx.run_for(4s);
    require(c_ok && s_ok, label);
    auto req_end = clower.tx_capture.find("\r\n\r\n"), resp_end = slower.tx_capture.find("\r\n\r\n");
    require(req_end != std::string::npos && resp_end != std::string::npos, "ws upgrade headers captured");
    auto req_hdrs = std::string_view(clower.tx_capture).substr(0, req_end);
    auto resp_hdrs = std::string_view(slower.tx_capture).substr(0, resp_end);
    require(req_hdrs.contains("X-Stream-Fin: offer-v1") && resp_hdrs.contains("X-Stream-Fin: accept-v1"),
            "ws half-close negotiated");
    require(req_hdrs.find(expected_hdr) != std::string_view::npos &&
            resp_hdrs.find("Sec-WebSocket-Protocol") == std::string_view::npos &&
            req_hdrs.find("?ed=") == std::string_view::npos, "ws early wire headers");
}
auto ws_reject_server(websocket::GenericStream<WsTestLower>& srv, httpupgrade::Profile const& prof, bool& rej) -> capy::task<> {
    rej = !(co_await srv.activate_websocket(prof, websocket::Clock::now() + 2s)).has_value();
}
auto ws_send_bad_b64(io::local_stream_socket& sock) -> capy::task<> {
    std::string bad = "GET /max HTTP/1.1\r\nHost: cover.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                      "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                      "X-Early-Data: !!!not-base64url!!!\r\n\r\n";
    net::SocketByteStream raw(sock);
    (void)co_await raw.send({reinterpret_cast<std::uint8_t const*>(bad.data()), bad.size()}, websocket::Clock::now() + 2s);
}
void test_websocket_early_data() {
    std::vector<std::uint8_t> med(5000), max8k(8192);
    for (std::size_t i = 0; i < med.size(); ++i) med[i] = static_cast<std::uint8_t>((i * 37 + 11) & 0xffu);
    for (std::size_t i = 0; i < max8k.size(); ++i) max8k[i] = static_cast<std::uint8_t>((i * 53 + 7) & 0xffu);
    auto plain = httpupgrade::Profile::client("cover.example", "/ws", {}, true);
    auto plain_server = httpupgrade::Profile::server("cover.example", "/ws", {}, true);
    require(plain && plain_server, "ws ordinary profile");
    run_ws_early_case("ws ordinary half-close", *plain, *plain_server, med, "Sec-WebSocket-Key:");
    require(!httpupgrade::Profile::client("cover.example", "/ws", {}, true, 1, "x-stream-fin"),
            "ws fin header reserved");
    auto c1 = httpupgrade::Profile::client("cover.example", "/ws", {}, true, 2048, "Sec-WebSocket-Protocol");
    auto s1 = httpupgrade::Profile::server("cover.example", "/ws", {}, true, 2048, "Sec-WebSocket-Protocol");
    require(c1 && s1, "ws profile 1");
    run_ws_early_case("ws explicit early-data 2048 + late frames", *c1, *s1, med, "Sec-WebSocket-Protocol: ");
    for (auto tail : {1u, 7u, 8u, 125u, 126u, 127u, 16384u, 16385u, 32771u})
        run_ws_early_case("ws masked frame boundaries", *c1, *s1,
            std::vector<std::uint8_t>(2048+tail,0xa5), "Sec-WebSocket-Protocol: ");
    auto c2 = httpupgrade::Profile::client("cover.example", "/tunnel?ed=2048", {}, true);
    auto s2 = httpupgrade::Profile::server("cover.example", "/tunnel", {}, true);
    require(c2 && s2 && c2->max_early_data() == 2048 && c2->path() == "/tunnel", "ws ?ed= profile");
    run_ws_early_case("ws ?ed=2048 round-trip", *c2, *s2, med, "Sec-WebSocket-Protocol: ");
    auto c3 = httpupgrade::Profile::client("cover.example", "/max", {}, true, 8192, "X-Early-Data");
    auto s3 = httpupgrade::Profile::server("cover.example", "/max", {}, true, 8192, "X-Early-Data");
    require(c3 && s3, "ws 8192 profile");
    run_ws_early_case("ws 8192-byte custom header", *c3, *s3, max8k, "X-Early-Data: ");
    auto ctx = io::make_io_context(false);
    io::local_stream_socket cs(ctx), ss(ctx);
    require(!io::connect_pair(cs, ss), "ws bad b64 pair");
    WsTestLower slower(ss); websocket::GenericStream<WsTestLower> server(slower);
    bool rejected = false;
    capy::run_async(ctx.get_executor())(ws_reject_server(server, *s3, rejected));
    capy::run_async(ctx.get_executor())(ws_send_bad_b64(cs));
    ctx.run_for(2s);
    require(rejected, "ws server rejects invalid early-data base64url");
}
