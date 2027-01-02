module;
#include "protocol_packet_stream.h"
export module plugin.sdk.uot_preface;
import std;

export namespace nexus::uot {
    inline constexpr nx_packet_preface_v1 preface{
        .version = NX_PACKET_PREFACE_ABI,
        .size = sizeof(nx_packet_preface_v1),
        .write = [](nx_destination const* destination, std::uint32_t connected, std::uint8_t* out, std::size_t capacity)
            noexcept -> std::size_t {
            if (!destination || !out || connected > 1) return 0;
            auto const& target = *destination;
            auto const count = target.length;
            if (!count || target.network != NX_UDP) return 0;
            auto type = target.family == 4 && count == 4 ? 1 :
                        target.family == 6 && count == 16 ? 4 : !target.family ? 3 : 0;
            auto head = type == 3 ? 3u : 2u;
            if (!type || capacity < head + count + 2) return 0;
            out[0] = static_cast<std::uint8_t>(connected);
            out[1] = static_cast<std::uint8_t>(type);
            if (type == 3) out[2] = count;
            std::memcpy(out + head, target.host, count);
            out[head + count] = static_cast<std::uint8_t>(target.port >> 8);
            out[head + count + 1] = static_cast<std::uint8_t>(target.port);
            return head + count + 2;
        },
        .read = [](std::uint8_t const* input, std::size_t length, std::size_t* consumed,
                   nx_destination* destination, std::uint32_t* connected) noexcept -> int {
            if (length < 2) return NX_READ_PREFIX;
            if (!input || !consumed || !destination || !connected) return -1;
            auto type = input[1];
            auto head = type == 3 ? 3u : 2u;
            if (length < head) return NX_READ_PREFIX;
            auto count = type == 1 ? 4u : type == 4 ? 16u : type == 3 ? input[2] : 0;
            if (!count) return -1;
            auto size = head + count + 2;
            if (length < size) return NX_READ_PREFIX;
            *destination = {.network = NX_UDP,
                            .family = static_cast<std::uint8_t>(type == 1 ? 4 : type == 4 ? 6 : 0),
                            .length = static_cast<std::uint8_t>(count),
                            .port = static_cast<std::uint16_t>(input[size - 2] << 8 | input[size - 1])};
            std::memcpy(destination->host, input + head, count);
            *connected = input[0] != 0;
            *consumed = size;
            return NX_READY;
        }
    };
}
