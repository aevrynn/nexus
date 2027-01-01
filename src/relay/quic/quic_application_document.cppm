// Executor-owned HTTP exchange and document-root access. The application
// constructs requests and decides which response fields to forward.
export module relay.quic_application_document;
import std;
import relay.quic_application_stream;
import http.connect;
import platform.ip_address;
import tls.profiles;
import tls.corosio_client;
import tls.corosio_application;
import tls.application_io;
import capy;
import corosio;

export namespace relay::quic_app::document {
    inline constexpr std::size_t max_file_bytes = 16u * 1024u * 1024u;
    inline constexpr std::size_t max_proxy_body_bytes = 4u * 1024u * 1024u;

    struct Response {
        std::uint16_t status = 404;
        std::string metadata;
        std::vector<std::uint8_t> body;
    };
    namespace detail {
        inline auto path_within_root(std::filesystem::path const& root, std::filesystem::path const& target) -> bool {
            // Both paths are canonical. Reject other roots, the directory
            // itself and any relative path that crosses its parent.
            auto relative = target.lexically_relative(root);
            return !relative.empty() && relative != "." && *relative.begin() != "..";
        }

        inline auto consume_response_chunk(http::ResponseDecoder& decoder, std::string_view data,
            Response& resp, bool& got_header, bool& complete) -> bool {
            while (!data.empty()) {
                auto step = decoder.feed(data);
                if (step.event == http::ResponseEvent::malformed || step.event == http::ResponseEvent::truncated || !step.consumed)
                    return false;
                data.remove_prefix(step.consumed);
                if (step.event == http::ResponseEvent::header && !step.informational) {
                    if (step.status_code < 200 || step.status_code > 599) return false;
                    resp.status = static_cast<std::uint16_t>(step.status_code);
                    resp.metadata = std::move(step.wire);
                    got_header = true;
                } else if ((step.event == http::ResponseEvent::data || step.event == http::ResponseEvent::complete) && !step.wire.empty()) {
                    if (!got_header || step.wire.size() > max_proxy_body_bytes - resp.body.size()) return false;
                    auto ptr = reinterpret_cast<std::uint8_t const*>(step.wire.data());
                    resp.body.insert(resp.body.end(), ptr, ptr + step.wire.size());
                }
                if (step.event == http::ResponseEvent::complete) { complete = true; return true; }
            }
            if (!complete && decoder.feed({}).event == http::ResponseEvent::complete) complete = true;
            return true;
        }

        inline auto exchange_http(corosio::io_context& ctx, corosio::endpoint ep, std::string const& wire_req,
            bool is_head, std::chrono::steady_clock::time_point deadline, std::stop_token stop)
            -> capy::task<std::optional<Response>> {
            corosio::tcp_socket sock(ctx);
            if (auto ec = sock.open(ep.address().family())) co_return std::nullopt;
            std::stop_callback on_stop(stop, [&]() noexcept { sock.cancel(); });
            if (stop.stop_requested()) co_return std::nullopt;
            auto [cec] = co_await corosio::timeout(sock.connect(ep), deadline);
            if (cec) co_return std::nullopt;
            auto [wec, written] = co_await corosio::timeout(
                capy::write(sock, capy::const_buffer(wire_req.data(), wire_req.size())), deadline);
            if (wec || written != wire_req.size()) co_return std::nullopt;
            http::ResponseDecoder decoder(is_head, false, http::ChunkOutput::payload);
            Response resp;
            bool got_header = false, complete = false;
            std::array<char, 4096> buf{};
            while (!complete) {
                auto [rec, n] = co_await corosio::timeout(
                    sock.read_some(capy::mutable_buffer(buf.data(), buf.size())), deadline);
                if (n > 0) {
                    if (!consume_response_chunk(decoder, {buf.data(), n}, resp, got_header, complete)) co_return std::nullopt;
                }
                if (rec) {
                    if (!complete) {
                        auto fin = decoder.finish();
                        if (fin.event != http::ResponseEvent::complete) co_return std::nullopt;
                        complete = true;
                    }
                    break;
                }
            }
            co_return got_header ? std::optional(std::move(resp)) : std::nullopt;
        }

        inline auto exchange_https(corosio::io_context& ctx, Document const& target, corosio::endpoint ep,
            std::string const& wire_req, bool is_head, std::chrono::steady_clock::time_point deadline, std::stop_token stop)
            -> capy::task<std::optional<Response>> {
            constexpr std::array<std::string_view, 1> alpn{"http/1.1"};
            auto profile = tls::ClientProfile::load(target.host, "", 0x001d, false, alpn);
            if (!profile) co_return std::nullopt;
            auto now_ms = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
            auto end_ms = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline.time_since_epoch()).count());
            auto wall = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
            auto hs = profile->handshake(now_ms, end_ms, wall);
            if (!hs) co_return std::nullopt;
            tls::detail::OwnedClient owned(ctx, std::move(*hs));
            std::stop_callback on_stop(stop, [&]() noexcept { owned.cancel(); });
            if (stop.stop_requested()) co_return std::nullopt;
            if (!co_await owned.start(ep)) co_return std::nullopt;
            auto* client = owned.client();
            auto* app = client ? client->application() : nullptr;
            if (!app) co_return std::nullopt;
            tls::detail::ApplicationDeadline app_dl{deadline};
            auto req_bytes = std::span(reinterpret_cast<std::uint8_t const*>(wire_req.data()), wire_req.size());
            if (!co_await app->send_all(req_bytes, app_dl)) { app->cancel(); co_return std::nullopt; }
            tls::detail::ApplicationStreamReader reader(*app);
            http::ResponseDecoder decoder(is_head, false, http::ChunkOutput::payload);
            Response resp;
            bool got_header = false, complete = false;
            std::array<std::uint8_t, 4096> buf{};
            while (!complete) {
                auto rd = co_await reader.read_some(buf, app_dl);
                if (!rd) co_return std::nullopt;
                if (rd->kind == tls::detail::AsyncStreamReadKind::backpressure) {
                    if (!co_await app->flush(app_dl)) co_return std::nullopt;
                    continue;
                }
                if (rd->kind == tls::detail::AsyncStreamReadKind::eof) {
                    if (decoder.finish().event != http::ResponseEvent::complete) co_return std::nullopt;
                    complete = true; break;
                }
                if (rd->kind == tls::detail::AsyncStreamReadKind::event) {
                    auto k = rd->event->kind;
                    if (k == tls::ApplicationEventKind::close_notify) {
                        if (decoder.finish().event != http::ResponseEvent::complete) co_return std::nullopt;
                        complete = true; break;
                    }
                    if (k == tls::ApplicationEventKind::key_update_requested) {
                        if (!co_await app->flush(app_dl)) co_return std::nullopt;
                    }
                    continue;
                }
                std::string_view data(reinterpret_cast<char const*>(buf.data()), rd->size);
                if (!consume_response_chunk(decoder, data, resp, got_header, complete)) { app->cancel(); co_return std::nullopt; }
            }
            (void)co_await app->close_notify(app_dl);
            co_return got_header ? std::optional(std::move(resp)) : std::nullopt;
        }
    }

    inline auto read_file(std::string_view directory, Document const& request) -> Response {
        Response resp;
        if (directory.empty()) return resp;
        std::error_code ec;
        auto root = std::filesystem::canonical(directory, ec);
        if (ec || !std::filesystem::is_directory(root, ec)) { resp.status = 404; return resp; }
        std::filesystem::path rel(request.path);
        if (rel.has_root_path()) return resp;
        auto candidate = rel.empty() ? (root / "index.html") : (root / rel);
        if (std::filesystem::is_directory(candidate, ec)) candidate /= "index.html";
        auto resolved = std::filesystem::canonical(candidate, ec);
        if (ec || !detail::path_within_root(root, resolved) || !std::filesystem::is_regular_file(resolved, ec)) {
            resp.status = 404; return resp;
        }
        auto sz = std::filesystem::file_size(resolved, ec);
        if (ec) { resp.status = 404; return resp; }
        if (sz > max_file_bytes) { resp.status = 413; return resp; }
        std::ifstream in(resolved, std::ios::binary);
        if (!in) { resp.status = 404; return resp; }
        resp.body.resize(static_cast<std::size_t>(sz));
        if (sz > 0 && !in.read(reinterpret_cast<char*>(resp.body.data()), static_cast<std::streamsize>(sz))) {
            resp.body.clear(); resp.status = 404; return resp;
        }
        resp.status = 200;
        resp.metadata = resolved.extension().string();
        return resp;
    }

    inline auto serve_proxy(corosio::io_context& ctx, Document const& proxy, std::stop_token stop = {})
        -> capy::task<Response> {
        Response bad_gw{502};
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        corosio::endpoint ep{};
        if (auto ip = platform::parse_ip_address(proxy.host)) {
            if (ip->size == 4) {
                corosio::ipv4_address::bytes_type b{};
                std::copy_n(ip->bytes.begin(), 4, b.begin());
                ep = {corosio::ipv4_address(b), proxy.port};
            } else {
                ep = {corosio::ipv6_address(ip->bytes), proxy.port};
            }
        } else {
            corosio::resolver res(ctx);
            std::stop_callback on_stop(stop, [&]() noexcept { res.cancel(); });
            if (stop.stop_requested()) co_return bad_gw;
            auto [ec, list] = co_await corosio::timeout(res.resolve(proxy.host, std::to_string(proxy.port)), deadline);
            if (ec || list.empty()) co_return bad_gw;
            ep = list.front();
        }
        auto result = proxy.secure
            ? co_await detail::exchange_https(ctx, proxy, ep, proxy.request, proxy.head, deadline, stop)
            : co_await detail::exchange_http(ctx, ep, proxy.request, proxy.head, deadline, stop);
        co_return result ? std::move(*result) : std::move(bad_gw);
    }
}
