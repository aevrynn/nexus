module;
#include <nexus/protocol_websocket.h>
#include <nexus/protocol_websocket_upgrade.h>
export module plugin.websocket;
import std;
import plugin.websocket.upgrade;

namespace {
    auto close_payload_valid(std::span<std::uint8_t const> bytes) noexcept -> bool {
        if (bytes.empty()) return true;
        if (bytes.size()==1) return false;
        auto status=(unsigned(bytes[0])<<8)|bytes[1];
        if (!(status>=3000 && status<5000) &&
            (status<1000 || status>1014 || status==1004 || status==1005 || status==1006)) return false;
        bytes=bytes.subspan(2);
        while (!bytes.empty()) {
            auto initial=bytes.front();
            if (initial<0x80) {bytes=bytes.subspan(1);continue;}
            auto size=initial>=0xc2 && initial<0xe0 ? 2u :
                initial>=0xe0 && initial<0xf0 ? 3u : initial>=0xf0 && initial<=0xf4 ? 4u : 0u;
            if (!size || size>bytes.size()) return false;
            auto tail=bytes.subspan(1,size-1);
            if ((initial==0xe0 && tail.front()<0xa0) || (initial==0xed && tail.front()>=0xa0) ||
                (initial==0xf0 && tail.front()<0x90) || (initial==0xf4 && tail.front()>=0x90) ||
                !std::ranges::all_of(tail,[](auto byte) {return (byte&0xc0)==0x80;})) return false;
            bytes=bytes.subspan(size);
        }
        return true;
    }

    // The destination can be the input itself or a disjoint frame buffer.
    auto xor_mask(std::uint8_t* dst,std::span<std::uint8_t const> bytes,
        std::uint8_t const* mask, std::uint64_t offset) noexcept -> void {
        if (bytes.empty()) return;
        std::size_t const n=bytes.size();
        auto const rot=static_cast<std::size_t>(offset&3u);
        std::array<std::uint8_t,8> pat{};
        for (std::size_t i=0;i<8;++i) pat[i]=mask[(rot+i)&3u];
        std::uint64_t m64=0;
        std::memcpy(&m64,pat.data(),8);
        std::size_t i=0;
        for (;i+8<=n;i+=8) {
            std::uint64_t w=0;
            std::memcpy(&w,bytes.data()+i,8);
            w^=m64;
            std::memcpy(dst+i,&w,8);
        }
        for (;i<n;++i) dst[i]=bytes[i]^pat[i&7u];
    }

    [[nodiscard]] constexpr auto header_size(std::size_t length) noexcept -> std::size_t {
        return length < 126 ? 2 : length <= 65535 ? 4 : 10;
    }

    // The caller owns the message and reserves header_size(length) bytes,
    // plus four mask bytes for client output.
    auto write_header(std::uint8_t* out, unsigned opcode, std::size_t length, bool client) noexcept -> void {
        out[0] = static_cast<std::uint8_t>(0x80 | opcode);
        auto mask = client ? 0x80u : 0u;
        if (length < 126) out[1] = static_cast<std::uint8_t>(mask | length);
        else if (length <= 65535) {
            out[1] = static_cast<std::uint8_t>(mask | 126);
            out[2] = static_cast<std::uint8_t>(length >> 8);
            out[3] = static_cast<std::uint8_t>(length);
        } else {
            out[1] = static_cast<std::uint8_t>(mask | 127);
            auto n = static_cast<std::uint64_t>(length);
            for (int i = 9; i > 1; --i) {
                out[i] = static_cast<std::uint8_t>(n);
                n >>= 8;
            }
        }
    }

    auto inspect(std::uint8_t const* input, std::size_t count, std::uint32_t flags,
                 std::size_t max_payload, nx_websocket_frame* result) noexcept -> int {
        if (!result || (!input && count)) return -1;
        *result = {};
        result->prefix = 2;
        if (count < 2) return 1;
        bool final = (input[0] & 0x80) != 0;
        bool masked = (input[1] & 0x80) != 0;
        auto opcode = static_cast<std::uint8_t>(input[0] & 0xf);
        std::uint64_t length = input[1] & 0x7f;
        auto extension = length == 126 ? 2u : length == 127 ? 8u : 0u;
        if ((input[0] & 0x70) || masked == bool(flags & NX_WEBSOCKET_CLIENT) || (opcode >= 8 && (!final || extension)))
            return -1;
        if (!(opcode <= NX_WEBSOCKET_BINARY || (opcode >= NX_WEBSOCKET_CLOSE && opcode <= NX_WEBSOCKET_PONG)))
            return -1;
        result->prefix += extension + (masked ? 4 : 0);
        if (count < 2 + extension) return 1;
        if (extension) {
            length = 0;
            for (std::size_t i = 0; i < extension; ++i) length = (length << 8) | input[2 + i];
            if ((extension == 2 && length < 126) || (extension == 8 && length < 65536) || length > INT64_MAX)
                return -1;
        }
        if (length > max_payload) return -2;
        if (count < result->prefix) return 1;
        if (opcode <= NX_WEBSOCKET_BINARY) {
            if (bool(flags & NX_WEBSOCKET_FRAGMENTED) != (opcode == 0) ||
                (opcode == NX_WEBSOCKET_TEXT && !(flags & NX_WEBSOCKET_ACCEPT_TEXT))) return -1;
            result->action = (flags & NX_WEBSOCKET_STREAM_FIN) && opcode == NX_WEBSOCKET_BINARY && final && !length
                ? NX_WEBSOCKET_END_INPUT : NX_WEBSOCKET_PAYLOAD;
        } else {
            result->action = opcode == NX_WEBSOCKET_CLOSE ? NX_WEBSOCKET_REPLY_CLOSE :
                opcode == NX_WEBSOCKET_PING ? NX_WEBSOCKET_REPLY_PONG : NX_WEBSOCKET_IGNORE;
        }
        result->payload = length;
        result->opcode = opcode;
        result->final = final;
        result->masked = masked;
        if (masked) std::copy_n(input + 2 + extension, 4, result->mask);
        return 0;
    }

    auto prefix(std::uint8_t opcode, std::size_t payload, std::uint8_t const* mask,
                std::uint8_t* output) noexcept -> std::size_t {
        if (!output || !(opcode <= NX_WEBSOCKET_BINARY || (opcode >= NX_WEBSOCKET_CLOSE && opcode <= NX_WEBSOCKET_PONG)) ||
            (opcode >= NX_WEBSOCKET_CLOSE && payload > 125) || payload > INT64_MAX) return 0;
        write_header(output, opcode, payload, mask != nullptr);
        auto count = header_size(payload);
        if (!mask) return count;
        std::memcpy(output + count, mask, 4);
        return count + 4;
    }

    auto mask(std::uint8_t* output, std::uint8_t const* input, std::size_t size, std::uint8_t const* key,
              std::uint64_t offset) noexcept -> void {
        if (input && output && key) xor_mask(output, {input, size}, key, offset);
    }

    auto valid_close(std::uint8_t const* data, std::size_t size) noexcept -> int {
        return (!size || data) && size <= 125 && close_payload_valid({data, size});
    }

    constexpr nx_websocket_v3 frames{NX_WEBSOCKET_ABI, sizeof(nx_websocket_v3), inspect, prefix, mask, valid_close};
    constexpr nx_extension extensions[]{
        {NX_WEBSOCKET_EXTENSION, &frames},
        {NX_WEBSOCKET_UPGRADE_EXTENSION, &nexus::websocket_wire::upgrade},
    };
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI,
        .size = sizeof(nx_protocol_v4),
        .capabilities = NX_TRANSPORT,
        .extensions = extensions,
        .extension_count = std::size(extensions),
        .name = "websocket",
    };
}

NX_PLUGIN_ENTRY(websocket) { return &descriptor; }
