// Relay transports share TLS setup, HTTP upgrades and HTTP tunnel adaptation.
module;
#include "../../../include/nexus/protocol_http_upgrade.h"
module relay:transport_helpers;
import std;
import httpupgrade;
import httpupgrade.stream;
import relay.module_loader;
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
        auto host = cfg.host.empty() && client ? fallback_host : std::string_view(cfg.host);
        if (!cfg.websocket) {
            auto loaded = relay::plugin_descriptor("module:httpupgrade", {}, NX_TRANSPORT);
            if (!loaded) return std::unexpected(std::move(loaded.error()));
            auto* table = nx_protocol_http_upgrade(*loaded);
            std::array<nx_http_field, httpupgrade::max_extra_fields> fields;
            if (cfg.headers.size() > fields.size()) return std::unexpected("too many HTTP Upgrade headers");
            std::ranges::transform(cfg.headers, fields.begin(), [](auto const& header) {
                return nx_http_field{{header.name.data(), header.name.size()}, {header.value.data(), header.value.size()}};
            });
            nx_http_upgrade_options options{
                .authority = {host.data(), host.size()},
                .path = {cfg.path.data(), cfg.path.size()},
                .headers = fields.data(),
                .header_count = cfg.headers.size(),
                .client = static_cast<std::uint8_t>(client),
            };
            auto profile = httpupgrade::Profile::bind(table, options);
            if (!profile) return std::unexpected("invalid HTTP Upgrade transport profile");
            return std::move(*profile);
        }
        std::vector<httpupgrade::Field> fields;
        fields.reserve(cfg.headers.size());
        for (auto const& h : cfg.headers) fields.push_back({h.name, h.value});
        auto built = client
            ? httpupgrade::Profile::client(host, cfg.path, fields, cfg.websocket, cfg.max_early_data, cfg.early_data_header_name)
            : httpupgrade::Profile::server(cfg.host, cfg.path, fields, cfg.websocket, cfg.max_early_data, cfg.early_data_header_name);
        if (!built) return std::unexpected("invalid WebSocket transport profile");
        return std::move(*built);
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
    struct HttpTunnelByteStream {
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
