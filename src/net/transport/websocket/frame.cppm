module;
#include "../../../../include/nexus/protocol_websocket.h"
export module websocket.frame;
import std;

export namespace websocket {
    using Frames = nx_websocket_v1;
    using Frame = nx_websocket_frame;
    inline constexpr auto prefix_capacity = NX_WEBSOCKET_PREFIX;

    inline auto prefix(Frames const& codec, std::span<std::uint8_t, NX_WEBSOCKET_PREFIX> output,
                       std::size_t payload) noexcept -> std::size_t {
        auto count = codec.prefix(NX_WEBSOCKET_BINARY, payload, nullptr, output.data());
        return count <= output.size() ? count : 0;
    }
}
