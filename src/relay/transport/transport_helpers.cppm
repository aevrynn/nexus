// Relay transports share TLS setup, HTTP upgrades and gRPC stream adaptation.
module;
#include "../../../include/nexus/protocol_http_record.h"
module relay:transport_helpers;
import std;
import httpupgrade;
import httpupgrade.stream;
import grpc.headers;
import relay.module_loader;
import grpc.session;
import grpc.multiplex;
import platform.ip_address;
#ifdef NEXUS_PLUGIN_TLS
import platform.wall_clock;
import net.unified_stream;
import tls.corosio_client;
import tls.client_handshake_io;
import tls.profiles;
import quic.ech_config;
#endif
import tls.byte_stream;
import capy;
import :types;
import :session_interface;

namespace relay::transport_detail {
#ifdef NEXUS_PLUGIN_TLS
    // Build the temporary handshake outside the suspended dial frame. Each
    // connection still has its own randomness and absolute handshake deadline.
    inline auto prepare_client(std::optional<tls::detail::ClientConnection<net::UnifiedStreamSocket>>& client,
                        net::UnifiedStreamSocket& socket,
                        tls::ShapedClientProfile const& profile, Clock::time_point deadline,
                        quic::EchConfig const* ech = nullptr) -> std::error_code {
        using namespace std::chrono;
        auto now = duration_cast<milliseconds>(Clock::now().time_since_epoch()).count();
        auto end = duration_cast<milliseconds>(deadline.time_since_epoch()).count();
        if (now < 0 || end <= now) return std::make_error_code(std::errc::timed_out);
        auto wall = platform::calibrated_wall_seconds();
        if (wall < 0) return std::make_error_code(std::errc::invalid_argument);
        auto handshake = profile.handshake(static_cast<std::uint64_t>(now), static_cast<std::uint64_t>(end), wall, {}, ech);
        if (!handshake) return std::make_error_code(std::errc::protocol_error);
        client.emplace(socket, std::move(*handshake));
        return {};
    }
#endif
    inline auto compile_httpupgrade(HttpUpgradeTransport const& cfg, bool client, std::string_view fallback_host)
        -> std::expected<httpupgrade::Profile, std::string> {
        std::vector<httpupgrade::Field> fields;
        fields.reserve(cfg.headers.size());
        for (auto const& h : cfg.headers) fields.push_back({h.name, h.value});
        auto host = cfg.host.empty() ? fallback_host : std::string_view(cfg.host);
        auto built = client
            ? httpupgrade::Profile::client(host, cfg.path, fields, cfg.websocket, cfg.max_early_data, cfg.early_data_header_name)
            : httpupgrade::Profile::server(cfg.host, cfg.path, fields, cfg.websocket, cfg.max_early_data, cfg.early_data_header_name);
        if (!built) return std::unexpected("invalid HTTPUpgrade/WebSocket transport profile");
        return std::move(*built);
    }

    struct GrpcSettings {
        grpc::RequestProfile request;
        grpc::ResponsePolicy response = grpc::ResponsePolicy::standard;
        grpc::Limits limits{};
        std::size_t max_sessions = 0;
    };

    inline auto compile_grpc(GrpcTransport const& cfg, bool client, std::string_view fallback_host)
        -> std::expected<GrpcSettings, std::string> {
        if (!client && (cfg.response_policy != GrpcTransport::ResponsePolicy::standard || cfg.authority.empty()))
            return std::unexpected("invalid gRPC inbound policy/authority");
        std::string_view authority = cfg.authority;
        std::string bracketed;
        if (client && authority.empty()) {
            authority = fallback_host;
            if (auto ip = platform::parse_ip_address(authority); ip && ip->size == 16) {
                bracketed.reserve(authority.size() + 2);
                bracketed.append("[").append(authority).append("]");
                authority = bracketed;
            }
        }
        auto loaded = relay::plugin_descriptor("module:grpc", {}, NX_TRANSPORT);
        if (!loaded) return std::unexpected(std::move(loaded.error()));
        auto* codec = nx_protocol_http_record(*loaded);
        if (!nx_http_record_valid(codec)) return std::unexpected("invalid gRPC record transport");
        auto req = grpc::RequestProfile::create(cfg.service_name, authority, true, codec);
        auto resp = cfg.response_policy == GrpcTransport::ResponsePolicy::standard
            ? grpc::ResponsePolicy::standard : grpc::ResponsePolicy::sing_box_lite;
        grpc::Limits lim{cfg.input_window, cfg.message_bytes, cfg.hunk_bytes,
                         cfg.output_bytes, cfg.output_messages, cfg.library_bytes,
                         cfg.idle_timeout_ms, cfg.ping_timeout_ms, cfg.permit_without_stream,
                         cfg.effective_max_concurrent_streams(client)};
        if (!req || !grpc::MultiplexSession::create(client ? grpc::Role::client : grpc::Role::server, *req, resp, lim))
            return std::unexpected("invalid gRPC request/limits");
        return GrpcSettings{std::move(*req), resp, lim, cfg.max_sessions};
    }

    template<class Stream>
    auto handshake_ws_or_hu(Stream& stream, httpupgrade::Profile const& profile, Clock::time_point deadline)
        -> capy::task<bool> {
        if (profile.websocket()) {
            auto ws = co_await stream.activate_websocket(profile, deadline);
            co_return ws.has_value();
        }
        auto ready = profile.is_client()
            ? co_await httpupgrade::connect(stream, profile, deadline)
            : co_await httpupgrade::accept(stream, profile, deadline);
        if (!ready) co_return false;
        co_return stream.prepend_owned(std::move(ready->unread));
    }

    template<class Rpc>
    struct GrpcByteStream {
        Rpc& rpc;
        Session* touch = nullptr;

        static auto limit(std::optional<Clock::time_point> deadline) noexcept -> Clock::time_point {
            return deadline ? *deadline : Clock::now() + std::chrono::seconds(300);
        }

        auto read(std::span<std::uint8_t> bytes, std::optional<Clock::time_point> deadline = {},
                  bool preserve = false) -> capy::task<std::expected<std::size_t, tls::detail::ByteStreamError>> {
            auto r = co_await rpc.read(bytes, limit(deadline), preserve);
            if (!r) co_return std::unexpected(r.error());
            if (*r && touch) touch->touched = Clock::now();
            co_return *r;
        }
        auto send(std::span<std::uint8_t const> bytes, std::optional<Clock::time_point> deadline = {})
            -> capy::task<bool> {
            auto lim = limit(deadline);
            auto ok = co_await rpc.send(bytes, lim);
            if (ok && touch) touch->touched = Clock::now();
            co_return ok;
        }
        auto close_output(std::optional<Clock::time_point> deadline = {}) -> capy::task<bool> {
            return rpc.close_output(limit(deadline));
        }
        auto cancel() noexcept -> void { rpc.cancel(); }
    };
}
