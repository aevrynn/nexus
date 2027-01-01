export module reality.server_credential;
import std;
import reality.auth;
import tls.server_credential;
import tls.certificate_verify;

export namespace reality {
    enum class CredentialError { invalid_key, invalid_certificate, crypto_failure };
    // A DER Ed25519 certificate template and matching DER private key belong to
    // the server profile. This returns a separate per-handshake credential;
    // neither input nor AuthKey is retained by reference.
    [[nodiscard]] auto make_server_credential(AuthKey const& auth,tls::ServerCredential const& template_credential)
        -> std::expected<tls::ServerCredential,CredentialError>;
    [[nodiscard]] auto make_server_credential_mldsa65(AuthKey const& auth,crypto::Mldsa65Private const& mldsa65_key,
        tls::ServerCredential const& template_credential,std::span<std::uint8_t const> client_hello,
        std::span<std::uint8_t const> server_hello) -> std::expected<tls::ServerCredential,CredentialError>;
    [[nodiscard]] auto make_server_credential(AuthKey const& auth,std::span<std::uint8_t const> certificate,
        std::span<std::uint8_t const> private_key) -> std::expected<tls::ServerCredential,CredentialError>;
}
namespace reality {
    auto make_server_credential(AuthKey const& auth,tls::ServerCredential const& template_credential)
        -> std::expected<tls::ServerCredential,CredentialError> {
        if (auth.view().size()!=32) return std::unexpected(CredentialError::invalid_key);
        auto certificate=template_credential.certificate();
        auto fields=tls::ed25519_certificate_fields(certificate);
        if (!fields || template_credential.scheme()!=0x0807 || certificate.size()<67 ||
            certificate[certificate.size()-67]!=3 || certificate[certificate.size()-66]!=65 || certificate[certificate.size()-65]!=0 ||
            !std::ranges::equal(certificate.last(64),fields->signature)) return std::unexpected(CredentialError::invalid_certificate);
        auto mac=crypto::hmac(crypto::Hash::sha512,auth.view(),fields->public_key);
        if (!mac || mac->size()!=64) return std::unexpected(CredentialError::crypto_failure);
        struct Wipe { crypto::Bytes& bytes; ~Wipe(){ crypto::cleanse(bytes); } } wipe{*mac};
        crypto::Bytes encoded(certificate.begin(),certificate.end()); std::ranges::copy(*mac,encoded.end()-64);
        auto credential=template_credential.with_certificate(encoded);
        if (!credential) return std::unexpected(CredentialError::invalid_certificate);
        return std::move(*credential);
    }
    auto make_server_credential_mldsa65(AuthKey const& auth,crypto::Mldsa65Private const& mldsa65_key,
        tls::ServerCredential const& template_credential,std::span<std::uint8_t const> client_hello,
        std::span<std::uint8_t const> server_hello) -> std::expected<tls::ServerCredential,CredentialError> {
        if (auth.view().size()!=32 || client_hello.empty() || server_hello.empty())
            return std::unexpected(CredentialError::invalid_key);
        auto certificate=template_credential.certificate();
        auto fields=tls::ed25519_certificate_fields(certificate);
        if (!fields || !fields->mldsa65_extension || template_credential.scheme()!=0x0807 || certificate.size()<67+3316 ||
            certificate[certificate.size()-67]!=3 || certificate[certificate.size()-66]!=65 || certificate[certificate.size()-65]!=0 ||
            !std::ranges::equal(certificate.last(64),fields->signature))
            return std::unexpected(CredentialError::invalid_certificate);
        // Locate DER OID 0.0 (06 01 00) + OCTET STRING length 3309 (04 82 0C ED) + placeholder bytes.
        static constexpr std::array<std::uint8_t,7> marker{0x06,0x01,0x00,0x04,0x82,0x0c,0xed};
        auto it=std::ranges::search(certificate,marker);
        if (it.empty()) return std::unexpected(CredentialError::invalid_certificate);
        auto ext_offset=static_cast<std::size_t>(it.end()-certificate.begin());
        if (ext_offset+3309>certificate.size()-67 ||
            !std::ranges::equal(certificate.subspan(ext_offset,3309),*fields->mldsa65_extension))
            return std::unexpected(CredentialError::invalid_certificate);
        auto mac=crypto::hmac(crypto::Hash::sha512,auth.view(),fields->public_key);
        if (!mac || mac->size()!=64) return std::unexpected(CredentialError::crypto_failure);
        struct Wipe { crypto::Bytes& bytes; ~Wipe(){ crypto::cleanse(bytes); } } wipe{*mac};
        std::array<std::span<std::uint8_t const>,3> parts{
            std::span<std::uint8_t const>{fields->public_key}, client_hello, server_hello
        };
        auto extra_mac=crypto::hmac_parts(crypto::Hash::sha512,auth.view(),parts);
        if (!extra_mac || extra_mac->size()!=64) return std::unexpected(CredentialError::crypto_failure);
        Wipe wipe_extra{*extra_mac};
        auto mldsa_sig=mldsa65_key.sign(*extra_mac);
        if (!mldsa_sig) return std::unexpected(CredentialError::crypto_failure);
        crypto::Bytes encoded(certificate.begin(),certificate.end());
        std::ranges::copy(*mldsa_sig,encoded.begin()+static_cast<std::ptrdiff_t>(ext_offset));
        std::ranges::copy(*mac,encoded.end()-64);
        auto credential=template_credential.with_certificate(encoded);
        if (!credential) return std::unexpected(CredentialError::invalid_certificate);
        return std::move(*credential);
    }
    auto make_server_credential(AuthKey const& auth,std::span<std::uint8_t const> certificate,
        std::span<std::uint8_t const> private_key) -> std::expected<tls::ServerCredential,CredentialError> {
        if (auth.view().size()!=32) return std::unexpected(CredentialError::invalid_key);
        auto fields=tls::ed25519_certificate_fields(certificate);
        // A DER X.509 certificate's final element is its signature BIT STRING.
        // Verify its exact suffix before replacing the 64 bytes.
        if (!fields || certificate.size()<67 || certificate[certificate.size()-67]!=3 ||
            certificate[certificate.size()-66]!=65 || certificate[certificate.size()-65]!=0 ||
            !std::ranges::equal(certificate.last(64),fields->signature)) return std::unexpected(CredentialError::invalid_certificate);
        auto mac=crypto::hmac(crypto::Hash::sha512,auth.view(),fields->public_key);
        if (!mac || mac->size()!=64) return std::unexpected(CredentialError::crypto_failure);
        struct Wipe { crypto::Bytes& bytes; ~Wipe(){ crypto::cleanse(bytes); } } wipe{*mac};
        crypto::Bytes signed_certificate(certificate.begin(),certificate.end());
        std::ranges::copy(*mac,signed_certificate.end()-64);
        auto credential=tls::ServerCredential::create(signed_certificate,private_key);
        if (!credential || credential->scheme()!=0x0807) return std::unexpected(CredentialError::invalid_certificate);
        return std::move(*credential);
    }
}
