module;
#include "../../../include/nexus/protocol_tls_auth.h"
export module relay.tls_auth_services;
import std;
import crypto.mldsa;
import relay.plugin_keys;

namespace {
    using Byte = std::uint8_t;
    using namespace boringssl;

    auto inspect_ed25519(nx_key_view der, Byte* public_key, Byte* signature, char const* oid,
                         Byte* extension, std::size_t extension_size) noexcept -> int {
        if (!der.data || !der.size || der.size > 1048576 || !public_key || !signature ||
            extension_size > 16384 || (extension_size && (!oid || !extension))) return -1;
        auto cursor = der.data;
        std::unique_ptr<X509, decltype(&X509_free)> cert(d2i_X509(nullptr, &cursor, static_cast<long>(der.size)), X509_free);
        if (!cert || cursor != der.data + der.size) return -1;
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(X509_get_pubkey(cert.get()), EVP_PKEY_free);
        std::size_t size = 32;
        if (!key || EVP_PKEY_id(key.get()) != evp_pkey_ed25519 ||
            EVP_PKEY_get_raw_public_key(key.get(), public_key, &size) != 1 || size != 32) return -1;
        ASN1_BIT_STRING const* sig = nullptr;
        X509_get0_signature(&sig, nullptr, cert.get());
        if (!sig || ASN1_BIT_STRING_unused_bits(sig) || ASN1_STRING_get_length(sig) != 64) return -1;
        std::copy_n(ASN1_STRING_get0_data(sig), 64, signature);
        if (!extension_size) return 0;
        std::unique_ptr<ASN1_OBJECT, decltype(&ASN1_OBJECT_free)> object(OBJ_txt2obj(oid, 1), ASN1_OBJECT_free);
        if (!object) return -1;
        auto index = X509_get_ext_by_OBJ(cert.get(), object.get(), -1);
        if (index < 0 || X509_get_ext_by_OBJ(cert.get(), object.get(), index) >= 0) return -1;
        auto const* field = X509_get_ext(cert.get(), index);
        auto const* data = field ? X509_EXTENSION_get_data(field) : nullptr;
        if (!data || ASN1_STRING_get_length(data) != static_cast<int>(extension_size)) return -1;
        std::copy_n(ASN1_STRING_get0_data(data), extension_size, extension);
        return 0;
    }

    auto signer(Byte const* seed) noexcept -> void* {
        if (!seed) return nullptr;
        try {
            auto key = crypto::Mldsa65Private::from_seed({seed, crypto::mldsa65_seed_bytes});
            return key ? new crypto::Mldsa65Private(std::move(*key)) : nullptr;
        } catch (...) { return nullptr; }
    }

    auto verifier(nx_key_view raw) noexcept -> void* {
        if (!raw.data || raw.size != crypto::mldsa65_public_key_bytes) return nullptr;
        try {
            auto key = crypto::Mldsa65Public::from_bytes({raw.data, raw.size});
            return key ? new crypto::Mldsa65Public(std::move(*key)) : nullptr;
        } catch (...) { return nullptr; }
    }

    auto sign(void const* key, nx_key_view message, Byte* signature, std::size_t size) noexcept -> int {
        if (!key || !message.data || !signature || size != crypto::mldsa65_signature_bytes) return -1;
        try {
            auto encoded = static_cast<crypto::Mldsa65Private const*>(key)->sign({message.data, message.size});
            if (!encoded) return -1;
            std::ranges::copy(*encoded, signature);
            return 0;
        } catch (...) { return -1; }
    }

    auto verify(void const* key, nx_key_view message, nx_key_view signature) noexcept -> int {
        if (!key || !message.data || !signature.data || signature.size != crypto::mldsa65_signature_bytes) return -1;
        try {
            return static_cast<crypto::Mldsa65Public const*>(key)->verify({message.data, message.size},
                {signature.data, signature.size}) ? 0 : -1;
        } catch (...) { return -1; }
    }

    constexpr nx_tls_auth_services_v1 table{
        NX_TLS_AUTH_ABI, sizeof(nx_tls_auth_services_v1), relay::plugin::key_services(), relay::plugin::hmac_segments(),
        inspect_ed25519, signer, verifier, [](void* key) { delete static_cast<crypto::Mldsa65Private*>(key); },
        [](void* key) { delete static_cast<crypto::Mldsa65Public*>(key); }, sign, verify,
    };
}

export namespace relay::tls_auth {
    auto services() noexcept -> nx_tls_auth_services_v1 const* { return &table; }
}
