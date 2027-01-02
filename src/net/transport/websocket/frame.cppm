module;
#include "../../../../include/nexus/protocol_websocket.h"
export module websocket.frame;
import std;
import crypto;

export namespace websocket {
    using Frames = nx_websocket_v3;
    using Frame = nx_websocket_frame;
    inline constexpr auto prefix_capacity = NX_WEBSOCKET_PREFIX;

    inline auto sha1(std::uint8_t const* data, std::size_t size, std::uint8_t* output) noexcept -> int {
        unsigned written = 0;
        return boringssl::EVP_Digest(data, size, output, &written, boringssl::EVP_sha1(), nullptr) &&
            written == 20 ? 0 : -1;
    }

    inline auto prefix(Frames const& codec, std::span<std::uint8_t, NX_WEBSOCKET_PREFIX> output,
                       std::size_t payload) noexcept -> std::size_t {
        auto count = codec.prefix(NX_WEBSOCKET_BINARY, payload, nullptr, output.data());
        return count <= output.size() ? count : 0;
    }
}
