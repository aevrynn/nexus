// Cross-platform loopback RFC 6455 multiplexed WebSocket client (/v1/ws) for Nexus Control API.
module desktop.http_control;

import std;
import desktop.os;

#include "http_ws_codec.hpp"

namespace desktop {
    using namespace ws_detail;

    auto compute_ws_accept_key(std::string_view sec_ws_key) -> std::string { return compute_accept(sec_ws_key); }
    auto HttpControlClient::stream_ws(this HttpControlClient const& self,
                                      std::vector<std::string> const& channels,
                                      std::function<bool(WsEvent&&)> on_event,
                                      std::stop_token stop,
                                      std::uint64_t since,
                                      std::uint32_t interval_ms,
                                      std::chrono::milliseconds connect_timeout,
                                      std::chrono::milliseconds poll_interval,
                                      std::function<void()> on_connected,
                                      std::function<bool()> want_connections)
        -> std::expected<void, std::string> {
        std::string host, bearer_token;
        struct WipeToken { std::string& s; ~WipeToken() { for (volatile char& c : s) c = '\0'; s.clear(); } } wipe_tok{bearer_token};
        std::uint16_t port = 0;
        {
            std::scoped_lock lk(self.mu_);
            host = self.host_;
            port = self.port_;
            bearer_token = self.bearer_token_;
        }
        if (host.empty() || port == 0 || !is_loopback_ws_host(host) || has_ws_forbidden_ctrl(bearer_token)) {
            return std::unexpected("WS control client requires loopback host");
        }
        if (channels.empty()) return std::unexpected("WS subscribe requires non-empty channels");

        std::string connect_host = (host.size() >= 2 && host.front() == '[' && host.back() == ']')
            ? host.substr(1, host.size() - 2) : host;
        auto stream = os::TcpStream::connect(connect_host, port, connect_timeout, "failed to resolve WS loopback host", "WS connect failed");
        if (!stream) return std::unexpected(stream.error());
        auto close_sock = [&] { stream->close(); };
        auto send_all = [&](std::string_view data) -> bool { return stream->send_all(data); };

        auto ws_key = generate_ws_key();
        auto expected_accept = compute_ws_accept_key(ws_key);
        std::string host_hdr = (connect_host.contains(':'))
            ? std::format("[{}]:{}", connect_host, port)
            : std::format("{}:{}", connect_host, port);
        std::string req = std::format(
            "GET /v1/ws HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            "Sec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n",
            host_hdr, ws_key);
        if (!bearer_token.empty()) req += std::format("Authorization: Bearer {}\r\n", bearer_token);
        req += "\r\n";

        bool const sent_upgrade = send_all(req);
        for (volatile char& ch : req) ch = '\0';
        req.clear(); req.shrink_to_fit();
        if (!sent_upgrade) { close_sock(); return std::unexpected("WS upgrade send failed"); }

        int const wait_ms = static_cast<int>(std::clamp<long long>(poll_interval.count(), 25, 1000));
        auto poll_read = [&](int timeout_ms) -> int { return stream->poll_readable(timeout_ms); };

        std::string rx, frag_buf;
        bool upgraded = false, frag_active = false;
        char buf[4096];
        auto const handshake_deadline = std::chrono::steady_clock::now() + std::max(connect_timeout, std::chrono::milliseconds{50});

        bool connections_active = std::ranges::contains(channels, "connections");
        while (!stop.stop_requested()) {
            // Only the socket owner sends frames. Keep log cursors and metrics live across tab changes.
            if (upgraded && want_connections) {
                bool const wanted = want_connections();
                if (wanted != connections_active) {
                    auto msg = wanted ? R"({"type":"subscribe","channels":["connections"]})"
                                      : R"({"type":"unsubscribe","channels":["connections"]})";
                    if (!send_all(encode_ws_client_frame(0x1u, msg))) {
                        close_sock();
                        return std::unexpected("WS subscription update failed");
                    }
                    connections_active = wanted;
                }
            }
            int poll_ms = wait_ms;
            if (!upgraded) {
                auto now = std::chrono::steady_clock::now();
                if (now >= handshake_deadline) { close_sock(); return std::unexpected("WS handshake timed out"); }
                poll_ms = static_cast<int>(std::clamp<long long>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(handshake_deadline - now).count(), 1, wait_ms));
            }
            int prc = poll_read(poll_ms);
            if (prc == 0) {
                if (!upgraded && std::chrono::steady_clock::now() >= handshake_deadline) { close_sock(); return std::unexpected("WS handshake timed out"); }
                continue;
            }
            if (prc < 0) { close_sock(); return std::unexpected("WS poll failed"); }
            auto n = stream->recv_some(buf);
            if (n == 0) {
                close_sock();
                return (!upgraded && !stop.stop_requested()) ? std::unexpected("WS closed before upgrade") : std::expected<void, std::string>{};
            }
            if (n < 0) { close_sock(); return std::unexpected("WS recv failed"); }
            rx.append(buf, static_cast<std::size_t>(n));

            if (!upgraded) {
                if (rx.size() > 32u * 1024u) { close_sock(); return std::unexpected("WS handshake too large"); }
                auto sep = rx.find("\r\n\r\n");
                if (sep == std::string::npos) continue;
                auto hdrs = std::string_view(rx).substr(0, sep);
                auto first_eol = hdrs.find("\r\n");
                auto status_line = first_eol == std::string_view::npos ? hdrs : hdrs.substr(0, first_eol);
                int code = 0;
                if (auto sp = status_line.find(' '); sp != std::string_view::npos) {
                    auto cs = status_line.substr(sp + 1);
                    std::from_chars(cs.data(), cs.data() + cs.size(), code);
                }
                auto accept_hdr = header_value_ci(hdrs, "sec-websocket-accept");
                if (code != 101 ||
                    !header_has_token_ci(header_value_ci(hdrs, "upgrade"), "websocket") ||
                    !header_has_token_ci(header_value_ci(hdrs, "connection"), "upgrade") ||
                    !ws_ct_equal(accept_hdr, expected_accept)) {
                    close_sock();
                    return std::unexpected(std::format("WS upgrade rejected (HTTP {})", code));
                }
                rx.erase(0, sep + 4);
                upgraded = true;

                std::string sub = "{\"type\":\"subscribe\",\"channels\":[";
                for (std::size_t i = 0; i < channels.size(); ++i) {
                    if (i > 0) sub.push_back(',');
                    sub += std::format("\"{}\"", json_escape(channels[i]));
                }
                auto clamped_ms = std::clamp<std::uint32_t>(interval_ms, 200u, 10000u);
                sub += std::format("],\"since\":{},\"interval_ms\":{}}}", since, clamped_ms);
                if (!send_all(encode_ws_client_frame(0x1u, sub))) {
                    close_sock();
                    return std::unexpected("WS subscribe send failed");
                }
                if (on_connected && !stop.stop_requested()) on_connected();
            }

            while (upgraded && !stop.stop_requested()) {
                ServerFrame frame{};
                auto st = decode_ws_server_frame(rx, frame, kMaxWsFrameBytes);
                if (st == FrameStatus::need_more) break;
                if (st == FrameStatus::too_large) {
                    (void)send_all(encode_ws_client_close(1009u));
                    close_sock();
                    return std::unexpected("WS frame exceeds 8 MiB cap");
                }
                if (st == FrameStatus::protocol_error) {
                    (void)send_all(encode_ws_client_close(1002u));
                    close_sock();
                    return std::unexpected("WS protocol error");
                }
                if (frame.opcode == 0x8u) {
                    (void)send_all(encode_ws_client_close(1000u));
                    close_sock();
                    return {};
                }
                if (frame.opcode == 0x9u) {
                    if (!send_all(encode_ws_client_frame(0xAu, frame.payload))) {
                        close_sock();
                        return std::unexpected("WS pong send failed");
                    }
                    continue;
                }
                if (frame.opcode == 0xAu) continue;
                std::string full_msg;
                if (frame.opcode == 0x0u) {
                    if (!frag_active) { (void)send_all(encode_ws_client_close(1002u)); close_sock(); return std::unexpected("WS unexpected continuation"); }
                    if (frag_buf.size() + frame.payload.size() > kMaxWsFrameBytes) {
                        (void)send_all(encode_ws_client_close(1009u)); close_sock(); return std::unexpected("WS fragmented message exceeds 8 MiB");
                    }
                    frag_buf.append(frame.payload);
                    if (!frame.fin) continue;
                    frag_active = false;
                    full_msg = std::move(frag_buf);
                    frag_buf.clear();
                } else if (frame.opcode == 0x1u) {
                    if (frag_active) { (void)send_all(encode_ws_client_close(1002u)); close_sock(); return std::unexpected("WS interleaved fragment"); }
                    if (!frame.fin) { frag_active = true; frag_buf = std::move(frame.payload); continue; }
                    full_msg = std::move(frame.payload);
                } else {
                    continue;
                }
                if (auto ev = parse_ws_envelope_json(full_msg)) {
                    if (on_event && !on_event(std::move(*ev))) {
                        (void)send_all(encode_ws_client_close(1000u));
                        close_sock();
                        return {};
                    }
                }
            }
        }
        if (upgraded && stop.stop_requested()) (void)send_all(encode_ws_client_close(1000u));
        close_sock();
        return {};
    }
}
