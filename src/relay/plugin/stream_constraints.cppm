module;
#include "../../../include/nexus/protocol_packet_stream.h"
module relay:stream_constraints;
import std;

namespace relay {
    struct StreamCapabilities {
        bool tls = false;
        bool tls13 = false;
        bool upgrade = false;
        bool websocket = false;
        bool grpc = false;
        bool channel = false;
        bool multiplex = false;
        bool masked = false;
    };

    // Apply the bound profile's capabilities before taking a pool lease or
    // opening a listener. A future requirement must never silently disappear.
    [[nodiscard]] inline auto check_stream_constraints(std::uint32_t requirements, StreamCapabilities carrier)
        -> std::expected<void, std::string> {
        constexpr std::uint32_t known = NX_REQUIRE_TLS | NX_REQUIRE_TLS13 | NX_REQUIRE_DETACHABLE |
            NX_REQUIRE_NO_GRPC | NX_REQUIRE_NO_HTTP_CHANNEL | NX_REQUIRE_NO_MUX | NX_REQUIRE_NO_FINALMASK |
            NX_REQUIRE_NO_WEBSOCKET | NX_REQUIRE_TLS_OR_HTTP_CHANNEL;
        if (requirements & ~known) return std::unexpected("unknown plugin stream requirements");
        if ((requirements & NX_REQUIRE_TLS) && !carrier.tls)
            return std::unexpected("plugin requires TLS");
        if ((requirements & NX_REQUIRE_TLS13) && (!carrier.tls || !carrier.tls13))
            return std::unexpected("plugin requires TLS 1.3");
        if ((requirements & NX_REQUIRE_TLS_OR_HTTP_CHANNEL) && !carrier.tls && !carrier.channel)
            return std::unexpected("plugin requires TLS or a split HTTP channel");
        if ((requirements & NX_REQUIRE_DETACHABLE) &&
            (!carrier.tls || carrier.upgrade || carrier.grpc || carrier.channel || carrier.multiplex))
            return std::unexpected("plugin requires a detachable TLS stream");
        if ((requirements & NX_REQUIRE_NO_GRPC) && carrier.grpc)
            return std::unexpected("plugin is incompatible with gRPC");
        if ((requirements & NX_REQUIRE_NO_HTTP_CHANNEL) && carrier.channel)
            return std::unexpected("plugin is incompatible with a split HTTP channel");
        if ((requirements & NX_REQUIRE_NO_MUX) && carrier.multiplex)
            return std::unexpected("plugin is incompatible with multiplexing");
        if ((requirements & NX_REQUIRE_NO_FINALMASK) && carrier.masked)
            return std::unexpected("plugin is incompatible with FinalMask");
        if ((requirements & NX_REQUIRE_NO_WEBSOCKET) && carrier.websocket)
            return std::unexpected("plugin is incompatible with WebSocket");
        if ((carrier.grpc && (carrier.upgrade || carrier.channel)) || (carrier.upgrade && carrier.channel))
            return std::unexpected("choose one stream transport");
        if ((carrier.grpc || carrier.websocket) && !carrier.tls)
            return std::unexpected("gRPC and WebSocket require TLS");
        return {};
    }
}
