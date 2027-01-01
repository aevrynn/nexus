module;
#include "../../include/nexus/protocol_keyed.h"

export module relay.plugin_aead;
import std;
import crypto;
import crypto.aead_context;

export namespace relay::plugin::key_detail {
    using Byte = std::uint8_t;
    using Size = std::size_t;

    auto valid(void const* data, Size size) noexcept -> bool {
        return !size || (data && size <= PTRDIFF_MAX &&
                         size <= UINTPTR_MAX - reinterpret_cast<std::uintptr_t>(data));
    }

    auto valid(nx_key_view view) noexcept -> bool { return valid(view.data, view.size); }

    auto disjoint(Byte const* out, Size length, nx_key_view input) noexcept -> bool {
        auto dst = reinterpret_cast<std::uintptr_t>(out), src = reinterpret_cast<std::uintptr_t>(input.data);
        return !input.size || (valid(input) && (dst < src ? src - dst >= length : dst - src >= input.size));
    }

    auto bytes(nx_key_view view) noexcept -> std::span<Byte const> { return {view.data, view.size}; }

    // Opaque handles are created, used and destroyed only by this module.
    auto create_key(std::uint32_t id, Byte const* key, Size length) noexcept -> nx_aead* {
        crypto::Aead algorithm;
        switch (id) {
        case NX_AES_128_GCM: algorithm = crypto::Aead::aes_128_gcm; break;
        case NX_AES_256_GCM: algorithm = crypto::Aead::aes_256_gcm; break;
        case NX_CHACHA20_POLY1305: algorithm = crypto::Aead::chacha20_poly1305; break;
        case NX_XCHACHA20_POLY1305: algorithm = crypto::Aead::xchacha20_poly1305; break;
        default: return nullptr;
        }
        if (length != (id == NX_AES_128_GCM ? 16u : 32u) || !valid(key, length)) return nullptr;
        auto* ctx = new (std::nothrow) crypto::AeadContext;
        if (!ctx || !ctx->reset(algorithm, {key, length})) {
            delete ctx;
            return nullptr;
        }
        return reinterpret_cast<nx_aead*>(ctx);
    }

    auto destroy_key(nx_aead* key) noexcept -> void {
        delete reinterpret_cast<crypto::AeadContext*>(key);
    }

    template<bool Seal>
    auto transform_to(nx_aead const* key, nx_key_view nonce, nx_key_view data, nx_key_view aad,
                      Byte* output, Size size) noexcept -> int {
        if (!key || !valid(nonce) || !valid(data) || !valid(aad) || !valid(output, size)) return -1;
        auto const* ctx = reinterpret_cast<crypto::AeadContext const*>(key);
        if constexpr (Seal) {
            if (size < NX_AEAD_TAG_BYTES || size - NX_AEAD_TAG_BYTES != data.size) return -1;
            return ctx->seal_to({output, size}, bytes(nonce), bytes(data), bytes(aad)) ? 0 : -1;
        } else {
            if (data.size < NX_AEAD_TAG_BYTES || data.size - NX_AEAD_TAG_BYTES != size) return -1;
            auto opened = ctx->open_to({output, size}, bytes(nonce), bytes(data), bytes(aad));
            if (opened) return 0;
            return opened.error() == crypto::Error::authentication_failed ? NX_KEY_AUTH_FAILED : -1;
        }
    }

    template<bool Seal>
    auto detached(nx_aead const* key, nx_key_view nonce, nx_key_view data, nx_key_view aad,
                  Byte* output, std::conditional_t<Seal, Byte, Byte const>* tag) noexcept -> int {
        if (!key || !valid(nonce) || !valid(data) || !valid(aad) || !valid(output, data.size) ||
            !valid(tag, NX_AEAD_TAG_BYTES)) return -1;
        auto const* ctx = reinterpret_cast<crypto::AeadContext const*>(key);
        std::span dst(output, data.size);
        std::span auth(tag, NX_AEAD_TAG_BYTES);
        if constexpr (Seal)
            return ctx->seal_detached_to(dst, bytes(nonce), bytes(data), auth, bytes(aad)) ? 0 : -1;
        else {
            auto result = ctx->open_detached_to(dst, bytes(nonce), bytes(data), auth, bytes(aad));
            if (result) return 0;
            return result.error() == crypto::Error::authentication_failed ? NX_KEY_AUTH_FAILED : -1;
        }
    }

    template<bool Seal>
    auto transform(nx_aead const* key, nx_buffer* block, Byte const* nonce, Size nonce_size,
                   Byte const* aad, Size aad_size) noexcept -> int {
        auto* data = nx_buffer_data(block);
        if (!data) return -1;
        if constexpr (Seal) {
            if (block->capacity - block->offset - block->length < NX_AEAD_TAG_BYTES) return -1;
        } else if (block->length < NX_AEAD_TAG_BYTES) return -1;
        auto size = Seal ? block->length + NX_AEAD_TAG_BYTES : block->length - NX_AEAD_TAG_BYTES;
        if (transform_to<Seal>(key, {nonce, nonce_size}, {data, block->length}, {aad, aad_size}, data, size))
            return -1;
        block->length = size;
        return 0;
    }

    auto seal_parts(nx_aead const* key, nx_key_view nonce, nx_key_view prefix, nx_key_view data,
                    Byte* output, Size size) noexcept -> int {
        if (!prefix.size) return transform_to<true>(key, nonce, data, {}, output, size);
        if (!key || !valid(nonce) || !valid(prefix) || !valid(data) || !valid(output, size) ||
            size < NX_AEAD_TAG_BYTES || prefix.size > size - NX_AEAD_TAG_BYTES ||
            size - NX_AEAD_TAG_BYTES - prefix.size != data.size) return -1;
        auto const* ctx = reinterpret_cast<crypto::AeadContext const*>(key);
        return ctx->seal_scatter_to({output, size}, bytes(nonce), bytes(prefix), bytes(data)) ? 0 : -1;
    }
}
