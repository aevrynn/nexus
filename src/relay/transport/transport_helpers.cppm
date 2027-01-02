// Relay transports share TLS setup, HTTP upgrades and HTTP tunnel adaptation.
module;
#include "../../../include/nexus/protocol_http_upgrade.h"
#include "../../../include/nexus/protocol_websocket.h"
#include "../../../include/nexus/protocol_websocket_upgrade.h"
module relay:transport_helpers;
import std;
import httpupgrade;
import httpupgrade.stream;
import relay.module_loader;
import relay.plugin_options;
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
        auto wall = platform::WallClock::seconds(profile.profile().wall_clock.get());
        if (wall < 0) return std::make_error_code(std::errc::invalid_argument);
        auto handshake = profile.handshake(static_cast<std::uint64_t>(now), static_cast<std::uint64_t>(end), wall, {}, ech);
        if (!handshake) return std::make_error_code(std::errc::protocol_error);
        client.emplace(socket, std::move(*handshake));
        return {};
    }
#endif
    inline auto compile_httpupgrade(HttpUpgradeTransport const& cfg, bool client, std::string_view fallback_host)
        -> std::expected<httpupgrade::Profile, std::string> {
        auto module = relay::plugin_descriptor(cfg.library, {}, NX_TRANSPORT);
        if (!module) return std::unexpected(std::move(module.error()));
        auto* upgrade = nx_protocol_http_upgrade(*module);
        auto* framed_upgrade = nx_protocol_websocket_upgrade(*module);
        if (bool(upgrade) == bool(framed_upgrade))
            return std::unexpected("transport must supply exactly one HTTP upgrade role");
        plugin::Options fields;
        if (auto assigned = fields.assign(cfg.options); !assigned)
            return std::unexpected(std::move(assigned.error()));
        nx_http_upgrade_options options{
            .authority = {fallback_host.data(), fallback_host.size()},
            .options = fields.get(),
            .client = static_cast<std::uint8_t>(client),
        };
        auto profile = upgrade ? httpupgrade::Profile::bind(upgrade, options)
            : httpupgrade::Profile::bind_websocket(nx_protocol_websocket(*module), framed_upgrade, options);
        if (!profile) {
            auto field = fields.error();
            return std::unexpected(field.empty() ? "HTTP upgrade transport rejected its options"
                                                 : "invalid HTTP upgrade option: " + field);
        }
        return std::move(*profile);
    }

    template<class Stream>
    auto handshake_upgrade(Stream& stream, httpupgrade::Profile const& profile, Clock::time_point deadline)
        -> capy::task<bool> {
        if (profile.framed()) {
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

        auto read(std::span<std::uint8_t> bytes, std::optional<Clock::time_point> deadline = {}, bool preserve = false) {
            return rpc.read(bytes, limit(deadline), preserve, touch ? &touch->touched : nullptr);
        }
        auto send(std::span<std::uint8_t const> bytes, std::optional<Clock::time_point> deadline = {}) {
            return rpc.send(bytes, limit(deadline), touch ? &touch->touched : nullptr);
        }
        auto close_output(std::optional<Clock::time_point> deadline = {}) -> capy::task<bool> {
            return rpc.close_output(limit(deadline));
        }
        auto cancel() noexcept -> void { rpc.cancel(); }
    };
}
