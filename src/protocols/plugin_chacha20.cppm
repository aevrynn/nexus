module;
#include "../../include/nexus/protocol_keyed.h"

export module relay.plugin_chacha20;
import std;
import boringssl;
import crypto;
import encoding.endian;
import relay.plugin_aead;

namespace relay::plugin::key_detail::chacha_packet {
    using Nonce = std::array<Byte, 12>;
    using Tag = std::array<Byte, 16>;
    constexpr Size overhead = 4 + NX_AEAD_TAG_BYTES;

    auto nonce(std::uint32_t sequence) noexcept -> Nonce {
        Nonce iv{};
        encoding::write_be32(std::span(iv).last<4>(), sequence);
        return iv;
    }

    // This construction authenticates the two encrypted fields together,
    // without the padding or length trailers of RFC 8439 AEAD.
    auto authenticate(Byte const* key, Nonce const& iv, std::span<Byte const> ciphertext,
                      std::span<Byte, 16> tag) noexcept -> void {
        std::array<Byte, 32> one_time{};
        boringssl::CRYPTO_chacha_20(one_time.data(), one_time.data(), one_time.size(), key, iv.data(), 0);
        crypto::poly1305_to(tag, one_time, ciphertext);
        crypto::cleanse(one_time);
    }

    auto seal_packet(Byte const* key, std::uint32_t sequence, Byte* packet, Size size) noexcept -> int {
        if (size <= overhead || !valid(packet, size) || !disjoint(packet, size, {key, 64})) return -1;
        std::span frame(packet, size);
        auto length = encoding::read_be32(frame.first<4>());
        if (length != size - overhead) return -1;
        auto iv = nonce(sequence);
        boringssl::CRYPTO_chacha_20(packet, packet, 4, key + 32, iv.data(), 0);
        boringssl::CRYPTO_chacha_20(packet + 4, packet + 4, length, key, iv.data(), 1);
        authenticate(key, iv, frame.first(size - NX_AEAD_TAG_BYTES), frame.last<NX_AEAD_TAG_BYTES>());
        return NX_READY;
    }

    auto open_prefix(Byte const* key, std::uint32_t sequence, Byte* packet, Size available,
                     std::uint32_t minimum, std::uint32_t maximum, Size* packet_size) noexcept -> int {
        auto* out = reinterpret_cast<Byte*>(packet_size);
        if (!minimum || minimum > maximum || !valid(packet, available) || !valid(out, sizeof(Size)) ||
            !disjoint(packet, available, {key, 64}) || !disjoint(out, sizeof(Size), {key, 64}) ||
            !disjoint(out, sizeof(Size), {packet, available})) return -1;
        if (available < 4) {
            *packet_size = 4;
            return NX_READ_PREFIX;
        }
        auto iv = nonce(sequence);
        std::array<Byte, 4> header;
        boringssl::CRYPTO_chacha_20(header.data(), packet, header.size(), key + 32, iv.data(), 0);
        Size length = encoding::read_be32(header);
        if (length < minimum || length > maximum || length > PTRDIFF_MAX - overhead) return -1;
        Size size = length + overhead;
        if (available < size) {
            *packet_size = size;
            return NX_READ_PREFIX;
        }
        std::span frame(packet, size);
        Tag expected;
        authenticate(key, iv, frame.first(size - NX_AEAD_TAG_BYTES), expected);
        if (!crypto::constant_time_equal(expected, frame.last<NX_AEAD_TAG_BYTES>())) return NX_KEY_AUTH_FAILED;
        boringssl::CRYPTO_chacha_20(packet + 4, packet + 4, length, key, iv.data(), 1);
        *packet_size = size;
        return NX_READY;
    }
}

export namespace relay::plugin::key_detail {
    inline constexpr nx_openssh_chacha20_poly1305_v1 chacha20_packets{
        .version = NX_OPENSSH_CHACHA20_POLY1305_ABI,
        .size = sizeof(nx_openssh_chacha20_poly1305_v1),
        .seal_packet = chacha_packet::seal_packet,
        .open_prefix = chacha_packet::open_prefix,
    };
}
