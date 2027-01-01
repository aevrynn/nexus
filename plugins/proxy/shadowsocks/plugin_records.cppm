module;
#include <nexus/protocol_listener.h>
export module plugin.shadowsocks.records;
import std;
import plugin.shadowsocks.channel;
import plugin.shadowsocks.wire;
import plugin.shadowsocks.profile;
import plugin.shadowsocks.stream;
import plugin.shadowsocks.crypto;

export namespace ss2022 {
    [[nodiscard]] inline auto open_stream(void const* config, std::uint32_t role, nx_destination const* target,
                                          std::uint64_t) noexcept -> void* try {
        auto* profile = static_cast<Profile const*>(config);
        if (!profile) return nullptr;
        if (profile->inbound) {
            if (role != NX_INBOUND || target || profile->mode == NX_PACKET_NATIVE) return nullptr;
        } else if (role != NX_OUTBOUND || !target || (target->network != NX_TCP &&
                   (target->network != NX_UDP || profile->mode != NX_PACKET_STREAM))) {
            return nullptr;
        }
        return new Stream(*profile);
    } catch (...) { return nullptr; }

    inline auto destroy_stream(void* state) noexcept -> void { delete static_cast<Stream*>(state); }

    [[nodiscard]] inline auto handshake(void* state, nx_destination* target, Byte* data, std::size_t capacity,
                                        std::size_t received, std::size_t* count) noexcept -> int try {
        if (!state || !target || !data || !count) return -1;
        return static_cast<Stream*>(state)->handshake(*target, {data, capacity}, received, *count);
    } catch (...) { return -1; }

    [[nodiscard]] inline auto token(void const* state) noexcept -> Id {
        return state ? static_cast<Stream const*>(state)->token() : 0;
    }

    [[nodiscard]] inline auto principal(void* state, std::size_t* length) noexcept -> char const* {
        if (!state || !length) return nullptr;
        auto name = static_cast<Stream const*>(state)->principal();
        *length = name.size();
        return name.empty() ? nullptr : name.data();
    }

    [[nodiscard]] inline auto send_record(void* state, Byte const* input, std::size_t size, Byte* out,
        std::size_t capacity, std::size_t* written, int final) noexcept -> int try {
        if (!state || !written) return -1;
        *written = 0;
        if (final) return size ? -1 : NX_READY;
        if (!size || !input || !out) return -1;
        auto count = static_cast<Stream*>(state)->send({input, size}, {out, capacity});
        if (!count) return -1;
        *written = *count;
        return NX_READY;
    } catch (...) { return -1; }

    [[nodiscard]] inline auto first_header(void* state, Byte const* input, std::size_t* body,
                                           std::size_t* plain) noexcept -> int try {
        if (!state || !input || !body || !plain) return -1;
        auto size = static_cast<Stream*>(state)->first_response(input);
        if (!size) return -1;
        *plain = *size;
        *body = *size + tag_size;
        return NX_READY;
    } catch (...) { return -1; }

    [[nodiscard]] inline auto record_header(void* state, Byte const* input, std::size_t* body,
                                            std::size_t* plain) noexcept -> int try {
        if (!state || !input || !body || !plain) return -1;
        std::array<Byte, 2> length;
        if (!static_cast<Stream*>(state)->receive({input, 2 + tag_size}, length)) return -1;
        *plain = read_be<std::uint16_t>(length.data());
        *body = *plain + tag_size;
        return NX_READY;
    } catch (...) { return -1; }

    [[nodiscard]] inline auto record_body(void* state, Byte const* input, std::size_t size,
                                          Byte* output, std::size_t count) noexcept -> int try {
        if (!state || !input || (!output && count)) return -1;
        return static_cast<Stream*>(state)->receive({input, size}, {output, count}) ? NX_READY : -1;
    } catch (...) { return -1; }

    [[nodiscard]] inline auto initial_record(void const* config) noexcept -> nx_record_v1 const* {
        static constexpr nx_record_v1 small{
            NX_RECORD_ABI, sizeof(nx_record_v1), 2 * 16 + fixed_size, max_body + tag_size, max_body,
            first_header, record_body
        };
        static constexpr nx_record_v1 large{
            NX_RECORD_ABI, sizeof(nx_record_v1), 2 * 32 + fixed_size, max_body + tag_size, max_body,
            first_header, record_body
        };
        auto* profile = static_cast<Profile const*>(config);
        if (!profile || profile->inbound) return nullptr;
        return profile->crypto.width() == 16 ? &small : &large;
    }

    inline constexpr nx_record_v1 records{
        NX_RECORD_ABI, sizeof(nx_record_v1), 2 + tag_size, max_body + tag_size, max_body, record_header, record_body
    };
    inline constexpr nx_stream_v1 stream{
        NX_STREAM_ABI, sizeof(nx_stream_v1), 0, max_response_overhead, nullptr, send_record
    };
    inline constexpr nx_transport_v1 transport{
        NX_TRANSPORT_ABI, sizeof(nx_transport_v1), open_stream, destroy_stream, nullptr, nullptr
    };
}
