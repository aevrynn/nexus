module;
#include "../../../include/nexus/protocol_http.h"
module relay:http_modern_h1;
import std;
import crypto;
import :http_stream;
import :http_h2_connect;
import :http_h2_server;
import http.connect;
import http.header;
import http2.client_types;
import http2.headers;
import tls.server_credential;
import tls.ech_server;
import tls.byte_stream;
import rules;
import socks5;
import relay.stream_relay;
import capy;
import corosio;
import :types;
import :traffic_interface;
import :session_interface;
import :internal_decls;
import :http_inbound_helpers;

namespace relay::http_modern_detail {
    struct HttpModernProfile {
        std::optional<tls::ServerCredential> credential;
        std::shared_ptr<tls::AtomicServerCredential> atomic_credential;
        std::vector<std::string> alpn;
        std::shared_ptr<tls::EchServerKeys const> ech_keys;
        std::shared_ptr<http_stream::Profile const> http;
        bool http2 = true;
        std::uint32_t handshake_timeout_ms = 10000;
    };

    inline auto write_upstream(Session& child, std::span<std::uint8_t const> bytes) -> capy::task<bool> {
        if (child.tunnel) {
            bool ok = co_await child.tunnel->send(bytes);
            if (ok) child.count_traffic(true, bytes.size());
            co_return ok;
        }
        if (bytes.empty()) co_return true;
        auto [ec, n] = co_await capy::write(child.target, capy::const_buffer(bytes.data(), bytes.size()));
        if (n) child.count_traffic(true, n);
        co_return !ec && n == bytes.size();
    }

    inline auto read_upstream(Session& child, std::span<std::uint8_t> buf) -> capy::task<std::expected<std::size_t, std::string>> {
        if (child.tunnel) co_return co_await child.tunnel->read(buf);
        auto [ec, n] = co_await child.target.read_some(capy::mutable_buffer(buf.data(), buf.size()));
        if (n || !ec || capy::is_eof(ec)) co_return n;
        co_return std::unexpected(ec.message());
    }

    inline auto forward_h2_request(Session& child, http_stream::H2ServerStream<tls::detail::ByteStream<corosio::tcp_socket>>& stream,
                                   std::span<http2::Header const> req_headers, std::string_view method,
                                   std::string_view authority, std::string_view path, Clock::time_point until) -> capy::task<> {
        std::string wire = std::format("{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
                                       method, path.empty() ? "/" : path, authority);
        std::optional<std::uint64_t> content_len;
        for (auto const& h : req_headers) {
            if (h.name.starts_with(':') || http_stream::header_ci_equal(h.name, "host") ||
                http_stream::header_ci_equal(h.name, "connection") || http_stream::header_ci_equal(h.name, "proxy-connection") ||
                http_stream::header_ci_equal(h.name, "proxy-authorization") || http_stream::header_ci_equal(h.name, "keep-alive") ||
                http_stream::header_ci_equal(h.name, "transfer-encoding") || http_stream::header_ci_equal(h.name, "upgrade") ||
                http_stream::header_ci_equal(h.name, "te") || http_stream::header_ci_equal(h.name, "trailer") ||
                http_stream::header_ci_equal(h.name, "proxy-authenticate"))
                continue;
            if (http_stream::header_ci_equal(h.name, "content-length")) {
                std::uint64_t parsed_cl = 0;
                auto const sv = http::trim_header_ows(h.value);
                auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), parsed_cl);
                if (ec != std::errc{} || ptr != sv.data() + sv.size() || (content_len && *content_len != parsed_cl)) {
                    std::array<http2::FieldView, 1> err{http2::FieldView{":status", "400"}};
                    if (stream.respond(err, true)) (void)co_await stream.finish_local({}, until);
                    co_return;
                }
                if (content_len) continue;
                content_len = parsed_cl;
            }
            wire.append(h.name).append(": ").append(h.value).append("\r\n");
        }
        bool const use_chunked = !content_len && method != "GET" && method != "HEAD" && method != "DELETE";
        if (use_chunked) wire.append("Transfer-Encoding: chunked\r\n");
        wire.append("\r\n");
        if (!co_await write_upstream(child, {reinterpret_cast<std::uint8_t const*>(wire.data()), wire.size()})) co_return;
        std::array<std::uint8_t, 8192> req_buf{};
        std::uint64_t body_sent = 0;
        for (;;) {
            auto n = co_await stream.read(req_buf, Clock::now() + std::chrono::seconds(60));
            if (!n || !*n) break;
            if (content_len && *n > *content_len - body_sent) co_return;
            body_sent += *n;
            if (use_chunked) {
                std::string hdr = std::format("{:x}\r\n", *n);
                if (!co_await write_upstream(child, {reinterpret_cast<std::uint8_t const*>(hdr.data()), hdr.size()})) co_return;
                if (!co_await write_upstream(child, std::span(req_buf).first(*n))) co_return;
                constexpr std::array<std::uint8_t, 2> crlf{'\r', '\n'};
                if (!co_await write_upstream(child, crlf)) co_return;
            } else {
                if (!co_await write_upstream(child, std::span(req_buf).first(*n))) co_return;
            }
        }
        if (use_chunked) {
            constexpr std::array<std::uint8_t, 5> end_chunk{'0', '\r', '\n', '\r', '\n'};
            if (!co_await write_upstream(child, end_chunk)) co_return;
        } else if (content_len && body_sent != *content_len) {
            co_return;
        }
        if (child.tunnel) (void)co_await child.tunnel->close_output();
        else (void)child.target.shutdown(corosio::shutdown_send);

        std::string resp_buf;
        std::array<std::uint8_t, 16384> rx{};
        std::size_t header_end = std::string::npos;
        while (resp_buf.size() < 32768) {
            auto got = co_await read_upstream(child, rx);
            if (!got || !*got) break;
            child.count_traffic(false, *got);
            resp_buf.append(reinterpret_cast<char const*>(rx.data()), *got);
            header_end = resp_buf.find("\r\n\r\n");
            if (header_end != std::string::npos) break;
        }
        if (header_end == std::string::npos) {
            std::array<http2::FieldView, 1> err{http2::FieldView{":status", "502"}};
            if (stream.respond(err, true)) (void)co_await stream.finish_local({}, until);
            co_return;
        }
        auto parsed = http::parse_forward_response(std::string_view(resp_buf).substr(0, header_end + 4), method == "HEAD");
        if (!parsed.status_code) {
            std::array<http2::FieldView, 1> err{http2::FieldView{":status", "502"}};
            if (stream.respond(err, true)) (void)co_await stream.finish_local({}, until);
            co_return;
        }
        std::string status_str = std::to_string(parsed.status_code);
        std::vector<std::string> lower_names, values;
        if (auto nl = std::string_view(resp_buf).find("\r\n"); nl != std::string::npos) {
            http::HeaderFieldCursor hf(std::string_view(resp_buf).substr(nl + 2, header_end - nl));
            for (auto step = hf.next(); step.status == http::HeaderFieldStatus::field; step = hf.next()) {
                std::string ln(step.field.name);
                for (char& c : ln) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                if (ln.starts_with(':') || ln == "connection" || ln == "keep-alive" ||
                    ln == "transfer-encoding" || ln == "upgrade" || ln == "proxy-connection")
                    continue;
                lower_names.push_back(std::move(ln));
                values.emplace_back(http::trim_header_ows(step.field.value));
            }
        }
        std::vector<http2::FieldView> h2_hdrs;
        h2_hdrs.push_back({":status", status_str});
        for (std::size_t i = 0; i < lower_names.size() && h2_hdrs.size() < 96; ++i)
            h2_hdrs.push_back({lower_names[i], values[i]});
        std::string tail = resp_buf.substr(header_end + 4);
        http::ChunkDecoder chunk_dec(http::ChunkOutput::payload);
        bool chunk_done = false;
        auto emit_chunk = [&](std::string_view data, bool fin) -> capy::task<bool> {
            if (parsed.chunked) {
                std::string decoded;
                auto r = chunk_dec.consume_some(data, decoded);
                if (r.status == http::ChunkStatus::malformed) co_return false;
                chunk_done = (r.status == http::ChunkStatus::complete);
                co_return co_await stream.send_raw_chunk(
                    {reinterpret_cast<std::uint8_t const*>(decoded.data()), decoded.size()},
                    fin || chunk_done, Clock::now() + std::chrono::seconds(60));
            }
            co_return co_await stream.send_raw_chunk(
                {reinterpret_cast<std::uint8_t const*>(data.data()), data.size()}, fin, Clock::now() + std::chrono::seconds(60));
        };
        if (!stream.respond(h2_hdrs, false)) co_return;
        if (!tail.empty()) {
            if (!co_await emit_chunk(tail, false) || chunk_done) co_return;
        }
        for (;;) {
            auto got = co_await read_upstream(child, rx);
            if (!got || !*got) { (void)co_await emit_chunk({}, true); co_return; }
            child.count_traffic(false, *got);
            if (!co_await emit_chunk(std::string_view(reinterpret_cast<char const*>(rx.data()), *got), false) || chunk_done) co_return;
        }
    }

    struct H1StreamIncoming {
        tls::detail::ByteStream<corosio::tcp_socket>& stream;
        std::string& pre;
        std::size_t off = 0;

        auto read(std::span<std::uint8_t> out, Clock::time_point dl = Clock::now() + std::chrono::seconds(300))
            -> capy::task<std::expected<std::size_t, tls::detail::ByteStreamError>> {
            if (off < pre.size()) {
                auto n = std::min(out.size(), pre.size() - off);
                std::copy_n(pre.data() + off, n, reinterpret_cast<char*>(out.data()));
                off += n;
                if (off == pre.size()) { std::string{}.swap(pre); off = 0; }
                co_return n;
            }
            co_return co_await stream.read(out, dl);
        }
        auto send(std::span<std::uint8_t const> in) -> capy::task<bool> {
            co_return co_await stream.send(in, Clock::now() + std::chrono::seconds(300));
        }
        auto close_output() -> capy::task<bool> {
            co_return co_await stream.close_output(Clock::now() + std::chrono::seconds(30));
        }
    };

    inline auto make_dst_request(http::ConnectRequest const& cr) -> socks5::Request {
        socks5::Request dst{};
        dst.status = socks5::Status::accepted;
        dst.port = cr.port;
        if (cr.kind == http::HostKind::domain) {
            dst.address_type = 3;
            dst.address_length = static_cast<std::uint8_t>(cr.host.size());
            std::copy(cr.host.begin(), cr.host.end(), dst.address.begin());
        } else {
            dst.address_type = cr.kind == http::HostKind::ipv4 ? 1 : 4;
            dst.address_length = cr.kind == http::HostKind::ipv4 ? 4 : 16;
            std::copy(cr.address.begin(), cr.address.end(), dst.address.begin());
        }
        return dst;
    }

    constexpr auto h1_error_reply(std::uint16_t code, bool head) noexcept -> std::string_view {
        switch (code) {
        case 403: return head ? "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                              : "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 10\r\n\r\nForbidden\n";
        case 407: return head ? "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Nexus\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                              : "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Nexus\"\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 30\r\n\r\nProxy Authentication Required\n";
        case 431: return head ? "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                              : "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 32\r\n\r\nRequest Header Fields Too Large\n";
        case 501: return head ? "HTTP/1.1 501 Not Implemented\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                              : "HTTP/1.1 501 Not Implemented\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 16\r\n\r\nNot Implemented\n";
        case 502: return head ? "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                              : "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 12\r\n\r\nBad Gateway\n";
        default:  return head ? "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                              : "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 12\r\n\r\nBad Request\n";
        }
    }

    inline auto serve_h1_tls(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
                             HttpModernProfile const& profile, tls::detail::ByteStream<corosio::tcp_socket>& tls_stream) -> capy::task<> {
        auto until = Clock::now() + std::chrono::milliseconds(profile.http->plan.handshake_ms);
        std::string buf;
        std::array<std::uint8_t, 4096> rx{};
        http::HeaderBoundary boundary;
        auto bstatus = http::HeaderBoundaryStatus::incomplete;
        auto const prefix = profile.http->plan.h1_prefix_bytes;
        while (bstatus == http::HeaderBoundaryStatus::incomplete && (!prefix || buf.size() < prefix)) {
            auto room = prefix ? std::min(rx.size(), prefix - buf.size()) : rx.size();
            auto got = co_await tls_stream.read(std::span(rx).first(room), until);
            if (!got || !*got) {
                if (!profile.http->extension()) co_return;
                break;
            }
            buf.append(reinterpret_cast<char const*>(rx.data()), *got);
            bstatus = boundary.inspect(buf);
        }
        bool const is_head = std::string_view(buf).starts_with("HEAD ");
        auto send_txt = [&](std::string_view msg, Clock::time_point dl) -> capy::task<bool> {
            co_return co_await tls_stream.send({reinterpret_cast<std::uint8_t const*>(msg.data()), msg.size()}, dl);
        };
        if (profile.http->extension()) {
            http_stream::Channel stream;
            http_stream::Output out(*profile.http);
            http_stream::Input input(buf);
            if (stream.start(*profile.http, input.message, out) != http_stream::Action::local) co_return;
            auto const& m = out.data.message;
            if (!m.status) co_return;
            auto response = std::format("HTTP/1.1 {} {}\r\n", m.status, http_stream::view(out.data.reason));
            for (auto const& field : std::span(m.headers, m.count))
                response.append(http_stream::view(field.name)).append(": ").append(http_stream::view(field.value)).append("\r\n");
            response.append(std::format("Content-Length: {}\r\nConnection: close\r\n\r\n", m.has_length ? m.length : m.body.size));
            response.append(http_stream::view(m.body));
            if (co_await send_txt(response, until)) (void)co_await tls_stream.close_output(until);
            co_return;
        }
        auto send_error = [&](std::uint16_t code, bool head) -> capy::task<> {
            auto const dl = std::max(until, Clock::now() + std::chrono::seconds(2));
            (void)co_await send_txt(h1_error_reply(code, head), dl);
            (void)co_await tls_stream.close_output(dl);
        };
        if (bstatus == http::HeaderBoundaryStatus::too_large) {
            co_await send_error(431, is_head);
            co_return;
        }
        auto const header_end = buf.find("\r\n\r\n");
        if (header_end == std::string::npos) {
            co_await send_error(400, is_head);
            co_return;
        }
        if (profile.http->authenticating()) {
            std::string_view auth_val;
            std::size_t auth_count = 0;
            std::string cleaned_hdr;
            auto hdr_block = std::string_view(buf).substr(0, header_end + 4);
            if (auto nl = hdr_block.find("\r\n"); nl != std::string::npos) {
                cleaned_hdr.reserve(hdr_block.size());
                cleaned_hdr.append(hdr_block.substr(0, nl + 2));
                auto rest = hdr_block.substr(nl + 2);
                while (!rest.empty()) {
                    auto line_end = rest.find("\r\n");
                    if (line_end == std::string_view::npos) break;
                    auto line = rest.substr(0, line_end);
                    rest.remove_prefix(line_end + 2);
                    if (line.empty()) break;
                    auto colon = line.find(':');
                    if (colon != std::string_view::npos &&
                        http_stream::header_ci_equal(line.substr(0, colon), "proxy-authorization")) {
                        ++auth_count;
                        auth_val = http::trim_header_ows(line.substr(colon + 1));
                        continue;
                    }
                    cleaned_hdr.append(line).append("\r\n");
                }
                cleaned_hdr.append("\r\n");
            }
            auto principal = auth_count == 1 ? profile.http->verify(auth_val) : std::nullopt;
            if (!principal) {
                if (!buf.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(buf.data()), buf.size()});
                co_await send_error(407, is_head);
                co_return;
            }
            if (!cleaned_hdr.empty()) {
                std::string tail_part = buf.substr(header_end + 4);
                crypto::cleanse({reinterpret_cast<std::uint8_t*>(buf.data()), buf.size()});
                buf = std::move(cleaned_hdr) + std::move(tail_part);
            }
            if (!session.admit_principal(*principal)) {
                co_await send_error(403, is_head);
                co_return;
            }
        }
        auto parsed = http::parse_connect(buf);
        if (parsed.status == http::ConnectStatus::accepted) {
            auto dst = make_dst_request(parsed);
            session.begin_traffic(TrafficProtocol::http_connect, dst.port);
            std::string tail = buf.substr(parsed.consumed);
            H1StreamIncoming incoming{tls_stream, tail};
            if (session.ordered_tcp) {
                if (!co_await send_txt("HTTP/1.1 200 Connection Established\r\n\r\n", until)) co_return;
                auto code = co_await http_inbound::dial_target(session, context, policy, dst, incoming);
                if (code != 0 || session.closed) co_return;
            } else {
                auto code = co_await http_inbound::dial_target(session, context, policy, dst, incoming);
                if (code != 0 || session.closed) {
                    co_await send_error(code == 2 ? 403 : 502, false);
                    co_return;
                }
                if (!co_await send_txt("HTTP/1.1 200 Connection Established\r\n\r\n", until)) co_return;
            }
            session.relaying = true;
            (void)co_await capy::when_all(
                stream_relay::direction(session, stream_relay::upload(session, incoming)),
                stream_relay::direction(session, stream_relay::download(session, incoming)));
            co_return;
        }
        auto fwd = http::parse_forward_request(buf);
        if (fwd.status != http::ConnectStatus::accepted) {
            auto const code = (parsed.status == http::ConnectStatus::too_large || fwd.status == http::ConnectStatus::too_large)
                ? std::uint16_t{431}
                : (fwd.status == http::ConnectStatus::unsupported ? std::uint16_t{501} : std::uint16_t{400});
            co_await send_error(code, is_head);
            co_return;
        }
        auto dst = make_dst_request(fwd.destination);
        session.begin_traffic(TrafficProtocol::http_forward, dst.port);
        std::string pre_up = fwd.wire + buf.substr(fwd.consumed);
        H1StreamIncoming incoming{tls_stream, pre_up};
        auto code = co_await http_inbound::dial_target(session, context, policy, dst, incoming);
        if (code != 0 || session.closed) {
            co_await send_error(code == 2 ? 403 : 502, fwd.head);
            co_return;
        }
        session.relaying = true;
        (void)co_await capy::when_all(
            stream_relay::direction(session, stream_relay::upload(session, incoming)),
            stream_relay::direction(session, stream_relay::download(session, incoming)));
    }
}
