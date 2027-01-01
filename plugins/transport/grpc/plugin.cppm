module;
#include <nexus/protocol_http_record.h>
export module plugin.grpc;
import std;
import plugin.grpc.message;

namespace {
    auto prefix(std::size_t bytes, std::size_t limit, std::uint8_t* out, std::size_t* written) noexcept -> int {
        if (!out || !written) return NX_HTTP_RECORD_MALFORMED;
        if (bytes > std::min(limit, nexus::grpc_wire::max_hunk_bytes)) return NX_HTTP_RECORD_TOO_LARGE;
        std::size_t size = 5;
        if (bytes) {
            out[size++] = 10;
            auto value = bytes;
            while (value >= 128) {
                out[size++] = static_cast<std::uint8_t>(value) | 128;
                value >>= 7;
            }
            out[size++] = static_cast<std::uint8_t>(value);
        }
        auto body = bytes + size - 5;
        out[0] = 0;
        for (unsigned i = 1; i < 5; ++i)
            out[i] = static_cast<std::uint8_t>(body >> (8 * (4 - i)));
        *written = size;
        return NX_HTTP_RECORD_READY;
    }

    auto inspect(std::uint8_t const* wire, std::size_t size, std::size_t record_limit,
        std::size_t payload_limit, nx_http_record* out) noexcept -> int {
        if (!out || (!wire && size)) return NX_HTTP_RECORD_MALFORMED;
        auto record = nexus::grpc_wire::inspect_record({wire, size}, record_limit, payload_limit);
        switch (record.status) {
        case nexus::grpc_wire::MessageStatus::accepted:
            *out = {record.wire_bytes, record.payload_offset, record.payload_bytes};
            return NX_HTTP_RECORD_READY;
        case nexus::grpc_wire::MessageStatus::incomplete:
            return NX_HTTP_RECORD_INCOMPLETE;
        case nexus::grpc_wire::MessageStatus::compressed:
            return NX_HTTP_RECORD_UNSUPPORTED;
        case nexus::grpc_wire::MessageStatus::too_large:
            return NX_HTTP_RECORD_TOO_LARGE;
        default:
            return NX_HTTP_RECORD_MALFORMED;
        }
    }

    constexpr nx_http_record_v1 codec{NX_HTTP_RECORD_ABI, sizeof(nx_http_record_v1), prefix, inspect};
    constexpr nx_extension extensions[]{{NX_HTTP_RECORD_EXTENSION, &codec}};
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI,
        .size = sizeof(nx_protocol_v4),
        .capabilities = NX_TRANSPORT,
        .extensions = extensions,
        .extension_count = 1,
        .name = "grpc",
    };
}

NX_PLUGIN_ENTRY(grpc) {
    return &descriptor;
}
