module;
#include "../../../../include/nexus/protocol_services.h"
#include "../../../../include/nexus/protocol_websocket_upgrade.h"
export module cli.svc_listener_http;
import std;
import capy;
import corosio;
import http.connect;
import http.header;
import net.tcp_connect;
import platform.socket_options;
import tls.profiles;
import tls.corosio_client;
import tls.encrypted_extensions;
import websocket.frame;
import websocket.handshake;
export import cli.svc_listener_transport;

export namespace cli::service_listener {
    [[nodiscard]] inline auto http_text(std::string_view s) noexcept -> nx_http_text {
        return {s.data(), s.size()};
    }

    [[nodiscard]] inline auto token(std::string_view value, std::string_view wanted) noexcept -> bool {
        for (;;) {
            auto comma = value.find(',');
            if (http::ascii_equal_ci(http::trim_header_ows(value.substr(0, comma)), wanted)) return true;
            if (comma == value.npos) return false;
            value.remove_prefix(comma + 1);
        }
    }

    struct Upgrade {
        int status{400};
        std::unique_ptr<void, void (*)(void*)> response_owner{nullptr, nullptr};
        std::string_view websocket_response;

        [[nodiscard]] auto response(this Upgrade const& self, nx_service_plan const& plan) -> std::string {
            if (self.status == 101)
                return std::format("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: {}\r\n\r\n", view(plan.upgrade));
            std::string_view status;
            switch (self.status) {
            case 200: status = "200 OK"; break;
            case 204: status = "204 No Content"; break;
            case 401: status = "401 Unauthorized"; break;
            case 403: status = "403 Forbidden"; break;
            case 404: status = "404 Not Found"; break;
            case 426: status = "426 Upgrade Required\r\nSec-WebSocket-Version: 13"; break;
            case 503: status = "503 Service Unavailable"; break;
            default: status = "400 Bad Request"; break;
            }
            return std::format("HTTP/1.1 {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status);
        }
    };

    [[nodiscard]] inline auto negotiate(nx_service_listener_v2 const& api, void const* config,
                                        nx_service_plan const& plan, websocket::Handshake const* ws_api, http::HeaderView const& header) -> Upgrade {
        auto first = header.first;
        if (!first.ends_with(" HTTP/1.1")) return {};
        first.remove_suffix(9);
        auto split = first.find(' ');
        if (!split || split == first.npos || split + 1 == first.size() || first.find(' ', split + 1) != first.npos)
            return {};
        std::array<nx_http_field, http::max_header_fields> fields;
        nx_http_message request{
            .method = http_text(first.substr(0, split)), .target = http_text(first.substr(split + 1)),
            .headers = fields.data(), .version = 1, .secure = static_cast<std::uint8_t>(plan.certificate.size != 0)
        };
        std::optional<std::string_view> protocol;
        bool connection = false;
        for (http::HeaderFieldCursor cursor(header.field_lines);;) {
            auto step = cursor.next();
            if (step.status == http::HeaderFieldStatus::end) break;
            if (step.status != http::HeaderFieldStatus::field) return {};
            auto [name, value] = step.field;
            fields[request.count++] = {http_text(name), http_text(value)};
            if (http::ascii_equal_ci(name, "upgrade")) {
                if (protocol && !http::ascii_equal_ci(*protocol, value)) return {};
                protocol = value;
                request.protocol = http_text(value);
            } else if (http::ascii_equal_ci(name, "host")) request.authority = http_text(value);
            else if (http::ascii_equal_ci(name, "connection")) connection |= token(value, "upgrade");
            else if (http::ascii_equal_ci(name, "transfer-encoding")) return {};
            else if (http::ascii_equal_ci(name, "content-length") && value != "0") return {};
        }
        auto status = api.route(config, &request);
        if (status != 101) return {.status = status};
        bool ws = protocol && (plan.flags & NX_SERVICE_WEBSOCKET) && http::ascii_equal_ci(*protocol, "websocket");
        if (!protocol || (!ws && !http::ascii_equal_ci(*protocol, view(plan.upgrade)))) return {.status = 426};
        if (!connection) return {};
        if (!ws) return {.status = 101};
        if (!ws_api) return {};
        nx_websocket_upgrade_output output{};
        auto decision = ws_api->service(websocket::sha1, fields.data(), request.count,
            http_text(view(plan.subprotocol)), &output);
        Upgrade result{.status = decision, .response_owner = {output.owner, ws_api->release_output}};
        if (decision == 101) {
            if (!output.header.data || !output.header.size || output.header.size > http::max_header_bytes)
                return {};
            result.websocket_response = {output.header.data, output.header.size};
        }
        return result;
    }

    inline auto read_upgrade(Stream& stream, nx_service_listener_v2 const& api, void const* config,
                             nx_service_plan const& plan, websocket::Handshake const* ws_api, Clock::time_point deadline) -> capy::task<Upgrade> {
        http::HeaderBoundary boundary;
        std::string input;
        std::array<std::uint8_t, 4096> buffer;
        while (boundary.inspect(input) == http::HeaderBoundaryStatus::incomplete) {
            auto rc = co_await stream.transport.read(buffer, deadline);
            if (!rc || !*rc) co_return Upgrade{.status = 0};
            input.append(reinterpret_cast<char const*>(buffer.data()), *rc);
        }
        auto header = http::inspect_header(input);
        if (header.status != http::HeaderStatus::complete) co_return Upgrade{};
        auto result = negotiate(api, config, plan, ws_api, header);
        if (result.status == 101 && input.size() > header.consumed) {
            auto prefix = bytes(input).subspan(header.consumed);
            if (!stream.transport.prepend_owned(std::vector(prefix.begin(), prefix.end()))) co_return Upgrade{};
        }
        co_return result;
    }

    struct Destination {
        std::string host, authority, target;
        std::string port;
        std::optional<corosio::endpoint> literal;
        std::optional<tls::ClientProfile> tls;

        [[nodiscard]] static auto create(std::string_view url) -> std::expected<Destination, std::string> {
            auto secure = url.starts_with("https://");
            if ((!secure && !url.starts_with("http://")) || url.contains('#') ||
                std::ranges::any_of(url, [](unsigned char c) { return c <= 32 || c == 127; }))
                return std::unexpected("invalid HTTP destination");
            url.remove_prefix(secure ? 8 : 7);
            auto end = url.find_first_of("/?");
            auto name = url.substr(0, end);
            if (name.empty() || name.contains('@')) return std::unexpected("invalid HTTP authority");
            std::string authority(name);
            if (!name.contains(':') || name.ends_with(']')) authority += secure ? ":443" : ":80";
            auto address = http::parse_destination_authority(authority);
            if (address.status != http::ConnectStatus::accepted) return std::unexpected("invalid HTTP address");
            Destination result;
            result.host = std::move(address.host);
            result.authority = std::move(authority);
            if (address.kind == http::HostKind::domain) result.port = std::to_string(address.port);
            else {
                nx_socket_address target{.port = address.port};
                target.ip.family = address.kind == http::HostKind::ipv4 ? 4 : 6;
                std::ranges::copy(address.address, target.ip.bytes);
                result.literal.emplace(endpoint(target));
            }
            if (end == url.npos || url[end] == '?') result.target = "/";
            if (end != url.npos) result.target += url.substr(end);
            if (secure) {
                constexpr std::array<std::string_view, 1> alpn{"http/1.1"};
                auto profile = tls::ClientProfile::load(result.host, {}, 0x001d, false, alpn);
                if (!profile) return std::unexpected(std::move(profile.error()));
                result.tls.emplace(std::move(*profile));
            }
            return result;
        }
    };

    struct Response {
        std::uint16_t status{};
        std::string body;
    };

    inline auto read_response(Transport& transport, std::size_t limit, Clock::time_point deadline)
        -> capy::task<Response> {
        http::ResponseDecoder decoder(false, false, http::ChunkOutput::payload);
        Response out;
        std::array<std::uint8_t, 4096> buffer;
        for (;;) {
            auto rc = co_await transport.read(buffer, deadline);
            if (!rc || *rc > limit) co_return Response{};
            if (!*rc) {
                if (decoder.finish().event != http::ResponseEvent::complete) co_return Response{};
                co_return out;
            }
            limit -= *rc;
            std::string_view data(reinterpret_cast<char const*>(buffer.data()), *rc);
            while (!data.empty()) {
                auto step = decoder.feed(data);
                if (!step.consumed || step.event == http::ResponseEvent::malformed ||
                    step.event == http::ResponseEvent::truncated) co_return Response{};
                data.remove_prefix(step.consumed);
                if (step.event == http::ResponseEvent::header) {
                    if (!step.informational) out.status = static_cast<std::uint16_t>(step.status_code);
                } else out.body += step.wire;
            }
            if (decoder.feed({}).event == http::ResponseEvent::complete) co_return out;
        }
    }

    inline auto post(corosio::io_context& io, Destination const& dest, nx_service_request const& request)
        -> capy::task<Response> {
        if (!request.timeout_ms || !request.max_response || !request.content_type.data ||
            !http::valid_header_field_value(view(request.content_type)) || (request.body.size && !request.body.data))
            co_return Response{};
        auto deadline = Clock::now() + std::chrono::milliseconds(request.timeout_ms);
        auto until = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline.time_since_epoch()).count());
        std::vector<corosio::endpoint> resolved;
        std::span<corosio::endpoint const> peers;
        if (dest.literal) peers = {&*dest.literal, 1};
        else {
            corosio::resolver resolver(io);
            auto [ec, list] = co_await corosio::timeout(resolver.resolve(dest.host, dest.port), deadline);
            if (ec || list.empty()) co_return Response{};
            for (auto const& peer : list) resolved.push_back(peer);
            peers = resolved;
        }
        Socket socket(io);
        platform::TcpSocketOptions options;
        bool failed = false;
        auto [error, peer] = co_await corosio::timeout(
            net::connect_tcp_endpoints(socket, peers, options, failed, deadline), deadline);
        if (error) co_return Response{};
        Transport transport(socket);
        if (dest.tls) {
            auto epoch = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            auto hs = dest.tls->handshake(now(), until, epoch);
            if (!hs) co_return Response{};
            auto result = co_await tls::detail::corosio_handshake(socket, *hs);
            if (!result) co_return Response{};
            auto* negotiated = hs->negotiated();
            if (!negotiated || (negotiated->alpn && !std::ranges::equal(*negotiated->alpn, bytes("http/1.1"))))
                co_return Response{};
            transport.enable_tls(*result);
        }
        auto wire = std::format("POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {}\r\n"
                                "Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                                dest.target, dest.authority, view(request.content_type), request.body.size, view(request.body));
        if (!co_await transport.send(bytes(wire), deadline)) co_return Response{};
        co_return co_await read_response(transport, request.max_response, deadline);
    }
}
