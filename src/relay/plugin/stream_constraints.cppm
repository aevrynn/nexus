module;
#include "../../../include/nexus/protocol_packet_stream.h"
module relay:stream_constraints;
import std;

namespace relay {
    struct StreamCapabilities {
        bool tls = false;
        bool tls13 = false;
        bool upgrade = false;
        bool framed_upgrade = false;
        bool http_tunnel = false;
        bool channel = false;
        bool multiplex = false;
        bool masked = false;
    };

    // Apply the bound profile's capabilities before taking a pool lease or
    // opening a listener. A future requirement must never silently disappear.
    [[nodiscard]] inline auto check_stream_constraints(std::uint32_t requirements, StreamCapabilities carrier)
        -> std::expected<void, std::string> {
        constexpr std::uint32_t known = NX_REQUIRE_TLS | NX_REQUIRE_TLS13 | NX_REQUIRE_DETACHABLE |
            NX_REQUIRE_NO_HTTP_TUNNEL | NX_REQUIRE_NO_HTTP_CHANNEL | NX_REQUIRE_NO_MUX | NX_REQUIRE_NO_CARRIER_TRANSFORM |
            NX_REQUIRE_NO_WEBSOCKET | NX_REQUIRE_TLS_OR_HTTP_CHANNEL;
        if (requirements & ~known) return std::unexpected("unknown plugin stream requirements");
        if ((requirements & NX_REQUIRE_TLS) && !carrier.tls)
            return std::unexpected("plugin requires TLS");
        if ((requirements & NX_REQUIRE_TLS13) && (!carrier.tls || !carrier.tls13))
            return std::unexpected("plugin requires TLS 1.3");
        if ((requirements & NX_REQUIRE_TLS_OR_HTTP_CHANNEL) && !carrier.tls && !carrier.channel)
            return std::unexpected("plugin requires TLS or a split HTTP channel");
        if ((requirements & NX_REQUIRE_DETACHABLE) &&
            (!carrier.tls || carrier.upgrade || carrier.http_tunnel || carrier.channel || carrier.multiplex))
            return std::unexpected("plugin requires a detachable TLS stream");
        if ((requirements & NX_REQUIRE_NO_HTTP_TUNNEL) && carrier.http_tunnel)
            return std::unexpected("plugin is incompatible with HTTP tunnels");
        if ((requirements & NX_REQUIRE_NO_HTTP_CHANNEL) && carrier.channel)
            return std::unexpected("plugin is incompatible with a split HTTP channel");
        if ((requirements & NX_REQUIRE_NO_MUX) && carrier.multiplex)
            return std::unexpected("plugin is incompatible with multiplexing");
        if ((requirements & NX_REQUIRE_NO_CARRIER_TRANSFORM) && carrier.masked)
            return std::unexpected("plugin is incompatible with carrier transforms");
        if ((requirements & NX_REQUIRE_NO_WEBSOCKET) && carrier.framed_upgrade)
            return std::unexpected("plugin is incompatible with framed HTTP upgrades");
        if ((carrier.http_tunnel && (carrier.upgrade || carrier.channel)) || (carrier.upgrade && carrier.channel))
            return std::unexpected("choose one stream transport");
        if ((carrier.http_tunnel || carrier.framed_upgrade) && !carrier.tls)
            return std::unexpected("HTTP tunnels and framed HTTP upgrades require TLS");
        return {};
    }
}
