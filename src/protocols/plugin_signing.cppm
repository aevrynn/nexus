module;
#include "../../include/nexus/protocol_keyed.h"

export module relay.plugin_signing;
import std;
import boringssl;
import relay.plugin_aead;

namespace relay::plugin::sign_detail {
    using namespace boringssl;
    using key_detail::valid;
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Number = std::unique_ptr<BIGNUM, decltype(&BN_clear_free)>;

    // Backend diagnostics are thread-local. Never leave a failed import or
    // verification on the next transport's error queue.
    struct ClearErrors {
        ~ClearErrors() { ERR_clear_error(); }
    };

    auto key_kind(EVP_PKEY const* key) noexcept -> int {
        if (!key) return -1;
        switch (EVP_PKEY_id(key)) {
        case evp_pkey_ed25519: return NX_KEY_ED25519;
        case evp_pkey_ec: {
            auto* ec = EVP_PKEY_get0_EC_KEY(key);
            if (ec && EC_GROUP_get_curve_name(EC_KEY_get0_group(ec)) == nid_x9_62_prime256v1)
                return NX_KEY_P256;
            break;
        }
        case evp_pkey_rsa: {
            auto bits = EVP_PKEY_bits(key);
            if (bits >= 2048 && bits <= static_cast<int>(8 * NX_RSA_MAX_BYTES)) return NX_KEY_RSA;
            break;
        }
        }
        return -1;
    }

    auto password(char* buffer, int capacity, int, void* context) noexcept -> int {
        if (!buffer || !context || capacity <= 0) return -1;
        auto pass = *static_cast<nx_key_view const*>(context);
        if (pass.size > static_cast<std::size_t>(capacity)) return -1;
        if (pass.size) std::memcpy(buffer, pass.data, pass.size);
        return static_cast<int>(pass.size);
    }

    auto from_pem(nx_key_view pem, nx_key_view pass) noexcept -> nx_signing_key* {
        if (!pem.size || pem.size > std::numeric_limits<int>::max() || !valid(pem) || !valid(pass)) return nullptr;
        ClearErrors clear;
        std::unique_ptr<BIO, decltype(&BIO_free)> bio(
            BIO_new_mem_buf(pem.data, static_cast<int>(pem.size)), BIO_free);
        if (!bio) return nullptr;
        Key key(PEM_read_bio_PrivateKey(bio.get(), nullptr, password, &pass), EVP_PKEY_free);
        if (key_kind(key.get()) < 0) return nullptr;
        return reinterpret_cast<nx_signing_key*>(key.release());
    }

    auto from_raw(std::uint32_t kind, nx_key_view secret) noexcept -> nx_signing_key* {
        if (secret.size != 32 || !valid(secret)) return nullptr;
        ClearErrors clear;
        EVP_PKEY* key = nullptr;
        if (kind == NX_KEY_ED25519)
            key = EVP_PKEY_from_raw_private_key(EVP_pkey_ed25519(), secret.data, secret.size);
        else if (kind == NX_KEY_P256)
            key = EVP_PKEY_from_ec_private_scalar(EVP_pkey_ec_p256(), secret.data, secret.size);
        return reinterpret_cast<nx_signing_key*>(key);
    }

    auto number(nx_key_view bytes) noexcept -> Number {
        if (!bytes.size || bytes.size > NX_RSA_MAX_BYTES || !valid(bytes) || !bytes.data[0])
            return {nullptr, BN_clear_free};
        return {BN_bin2bn(bytes.data, bytes.size, nullptr), BN_clear_free};
    }

    auto rsa_key(RSA* raw) noexcept -> Key {
        std::unique_ptr<RSA, decltype(&RSA_free)> rsa(raw, RSA_free);
        Key key(nullptr, EVP_PKEY_free);
        if (rsa && RSA_bits(rsa.get()) >= 2048) {
            key.reset(EVP_PKEY_new());
            if (key && EVP_PKEY_assign_RSA(key.get(), rsa.get())) (void)rsa.release();
            else key.reset();
        }
        return key;
    }

    auto from_rsa(nx_rsa_parts const* parts) noexcept -> nx_signing_key* {
        if (!parts || parts->n.size < 256) return nullptr;
        ClearErrors clear;
        auto n = number(parts->n), e = number(parts->e), d = number(parts->d);
        auto p = number(parts->p), q = number(parts->q), iqmp = number(parts->iqmp);
        if (!n || !e || !d || !p || !q || !iqmp) return nullptr;
        std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> ctx(BN_CTX_new(), BN_CTX_free);
        if (!ctx) return nullptr;
        auto exponent = [&](BIGNUM const* prime) -> Number {
            Number modulus(BN_dup(prime), BN_clear_free), result(BN_new(), BN_clear_free);
            if (!modulus || !result || !BN_sub_word(modulus.get(), 1) ||
                !BN_nnmod(result.get(), d.get(), modulus.get(), ctx.get())) result.reset();
            return result;
        };
        auto dp = exponent(p.get()), dq = exponent(q.get());
        if (!dp || !dq) return nullptr;
        // The constructor validates all components and owns its copies.
        auto key = rsa_key(RSA_new_private_key(n.get(), e.get(), d.get(), p.get(), q.get(),
                                               dp.get(), dq.get(), iqmp.get()));
        return reinterpret_cast<nx_signing_key*>(key.release());
    }

    auto destroy(nx_signing_key* key) noexcept -> void {
        EVP_PKEY_free(reinterpret_cast<EVP_PKEY*>(key));
    }

    auto empty_buffer(nx_buffer const* out) noexcept -> bool {
        return nx_buffer_valid(out) && !out->length;
    }

    auto public_key(nx_signing_key const* handle, nx_buffer* data, nx_buffer* exponent) noexcept -> int {
        if (!handle || !empty_buffer(data) || !empty_buffer(exponent) || data == exponent) return -1;
        ClearErrors clear;
        auto const* key = reinterpret_cast<EVP_PKEY const*>(handle);
        auto* out = nx_buffer_data(data);
        auto size = nx_buffer_tailroom(data);
        if (!key_detail::disjoint(out, size, {nx_buffer_data(exponent), nx_buffer_tailroom(exponent)})) return -1;
        auto kind = key_kind(key);
        switch (kind) {
        case NX_KEY_ED25519:
            if (size < 32 || !EVP_PKEY_get_raw_public_key(key, out, &size) || size != 32) return -1;
            break;
        case NX_KEY_P256: {
            auto* ec = EVP_PKEY_get0_EC_KEY(key);
            if (size < 65 || EC_POINT_point2oct(EC_KEY_get0_group(ec), EC_KEY_get0_public_key(ec),
                                               point_conversion_uncompressed, out, size, nullptr) != 65) return -1;
            size = 65;
            break;
        }
        case NX_KEY_RSA: {
            BIGNUM const *n = nullptr, *e = nullptr;
            RSA_get0_key(EVP_PKEY_get0_RSA(key), &n, &e, nullptr);
            if (!n || !e || size < BN_num_bytes(n) || nx_buffer_tailroom(exponent) < BN_num_bytes(e))
                return -1;
            size = BN_bn2bin(n, out);
            exponent->length = BN_bn2bin(e, nx_buffer_data(exponent));
            break;
        }
        default: return -1;
        }
        data->length = size;
        return kind;
    }

    auto rsa_digest(std::uint32_t hash) noexcept -> EVP_MD const* {
        if (hash == NX_SHA256) return EVP_sha256();
        if (hash == NX_SHA512) return EVP_sha512();
        return nullptr;
    }

    auto sign(nx_signing_key const* handle, std::uint32_t hash, nx_key_view message,
              nx_buffer* signature) noexcept -> int {
        if (!handle || !valid(message) || !empty_buffer(signature)) return -1;
        ClearErrors clear;
        auto const* key = reinterpret_cast<EVP_PKEY const*>(handle);
        auto* out = nx_buffer_data(signature);
        auto size = nx_buffer_tailroom(signature);
        if (!key_detail::disjoint(out, size, message)) return -1;
        auto kind = key_kind(key);
        if (kind == NX_KEY_P256) {
            std::array<std::uint8_t, 32> digest;
            if (hash != NX_SHA256 || size < 64 ||
                !EVP_Digest(message.data, message.size, digest.data(), nullptr, EVP_sha256(), nullptr) ||
                !ECDSA_sign_p1363(digest.data(), digest.size(), out, &size, size, EVP_PKEY_get0_EC_KEY(key)) ||
                size != 64) return -1;
        } else {
            auto* md = rsa_digest(hash);
            if (!((kind == NX_KEY_ED25519 && !hash) || (kind == NX_KEY_RSA && md)) ||
                size < static_cast<std::size_t>(EVP_PKEY_size(key))) return -1;
            ScopedEVP_MD_CTX ctx;
            EVP_PKEY_CTX* params = nullptr;
            if (!EVP_DigestSignInit(ctx.get(), &params, md, nullptr, key) ||
                (kind == NX_KEY_RSA && !EVP_PKEY_CTX_set_rsa_padding(params, rsa_pkcs1_padding)) ||
                !EVP_DigestSign(ctx.get(), out, &size, message.data, message.size)) return -1;
        }
        signature->length = size;
        return 0;
    }

    auto verify(std::uint32_t kind, std::uint32_t hash, nx_key_view data, nx_key_view exponent,
                nx_key_view message, nx_key_view signature) noexcept -> int {
        if (!valid(data) || !valid(exponent) || !valid(message) || !valid(signature)) return -1;
        if (kind != NX_KEY_RSA && (exponent.size || signature.size != 64)) return -1;
        ClearErrors clear;
        if (kind == NX_KEY_ED25519)
            return !hash && data.size == 32 &&
                ED25519_verify(message.data, message.size, signature.data, data.data) ? 0 : -1;
        if (kind == NX_KEY_P256) {
            if (hash != NX_SHA256 || data.size != 65) return -1;
            Key key(EVP_PKEY_from_ec_uncompressed_point(EVP_pkey_ec_p256(), data.data, data.size), EVP_PKEY_free);
            std::array<std::uint8_t, 32> digest;
            if (!key || !EVP_Digest(message.data, message.size, digest.data(), nullptr, EVP_sha256(), nullptr))
                return -1;
            return ECDSA_verify_p1363(digest.data(), digest.size(), signature.data, signature.size,
                                      EVP_PKEY_get0_EC_KEY(key.get())) ? 0 : -1;
        }
        auto* md = rsa_digest(hash);
        if (kind != NX_KEY_RSA || !md || data.size < 256 || signature.size != data.size) return -1;
        auto n = number(data), e = number(exponent);
        if (!n || !e) return -1;
        auto key = rsa_key(RSA_new_public_key(n.get(), e.get()));
        ScopedEVP_MD_CTX ctx;
        EVP_PKEY_CTX* params = nullptr;
        return key && EVP_DigestVerifyInit(ctx.get(), &params, md, nullptr, key.get()) &&
            EVP_PKEY_CTX_set_rsa_padding(params, rsa_pkcs1_padding) &&
            EVP_DigestVerify(ctx.get(), signature.data, signature.size, message.data, message.size) ? 0 : -1;
    }
}

export namespace relay::plugin::key_detail {
    inline constexpr nx_signing_v1 signing_services{
        .version = NX_SIGNING_ABI,
        .size = sizeof(nx_signing_v1),
        .from_pem = sign_detail::from_pem,
        .from_raw = sign_detail::from_raw,
        .from_rsa = sign_detail::from_rsa,
        .destroy = sign_detail::destroy,
        .public_key = sign_detail::public_key,
        .sign = sign_detail::sign,
        .verify = sign_detail::verify,
    };
}
