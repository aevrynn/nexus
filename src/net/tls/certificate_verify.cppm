export module tls.certificate_verify;
export import crypto;
import std;

export namespace tls {
    enum class CertificateVerifyError { invalid_certificate, invalid_message, unsupported_scheme, unoffered_scheme, invalid_transcript, invalid_signature, crypto_error };
    struct Ed25519CertificateFields {
        std::array<std::uint8_t,32> public_key;
        std::array<std::uint8_t,64> signature;
        std::optional<std::array<std::uint8_t,3309>> mldsa65_extension;
    };
    // Extracts fields only; does not authenticate the certificate.
    [[nodiscard]] auto ed25519_certificate_fields(std::span<std::uint8_t const> certificate_der)
        -> std::expected<Ed25519CertificateFields,CertificateVerifyError>;
    // Checks only the TLS 1.3 server CertificateVerify signature. Does not validate trust, hostname,
    // certificate validity, certificate usage, or handshake ordering. Certificate is one complete DER X.509 object.
    // Supports RSA-PSS rsae SHA256/384/512, ECDSA P256/384/521 and Ed25519, when offered.
    [[nodiscard]] auto verify_server_certificate_signature(std::span<std::uint8_t const> certificate_der,
        crypto::Hash transcript_algorithm, std::span<std::uint8_t const> transcript_hash,
        std::span<std::uint16_t const> offered_schemes, std::span<std::uint8_t const> handshake_message)
        -> std::expected<void,CertificateVerifyError>;
    struct VerifiedDelegatedCredential {
        std::uint16_t expected_cert_verify_algorithm = 0;
        crypto::Bytes spki_der;
    };
    // Verifies an RFC 9345 server DelegatedCredential extension (type 34) bound to leaf_der:
    // enforces digitalSignature KeyUsage, non-critical delegationUsage OID 1.3.6.1.4.1.44363.44,
    // valid_time <= 7 days, optional wall-clock window [notBefore, notBefore + valid_time],
    // offered scheme membership, leaf signature over "TLS, server delegated credentials",
    // and SPKI key/scheme compatibility.
    [[nodiscard]] auto verify_server_delegated_credential(std::span<std::uint8_t const> leaf_der,
        std::span<std::uint8_t const> dc_extension, std::span<std::uint16_t const> offered_dc_schemes,
        std::span<std::uint16_t const> offered_cert_schemes, std::optional<std::int64_t> verification_time = {})
        -> std::expected<VerifiedDelegatedCredential,CertificateVerifyError>;
    // Checks TLS 1.3 server CertificateVerify signature against a validated DER SubjectPublicKeyInfo
    // requiring exact scheme == required_scheme (RFC 9345 §4.1.2).
    [[nodiscard]] auto verify_server_spki_certificate_signature(std::span<std::uint8_t const> spki_der,
        crypto::Hash transcript_algorithm, std::span<std::uint8_t const> transcript_hash,
        std::uint16_t required_scheme, std::span<std::uint8_t const> handshake_message)
        -> std::expected<void,CertificateVerifyError>;
    // Checks only the TLS 1.3 client CertificateVerify signature ("TLS 1.3, client CertificateVerify").
    [[nodiscard]] auto verify_client_certificate_signature(std::span<std::uint8_t const> certificate_der,
        crypto::Hash transcript_algorithm, std::span<std::uint8_t const> transcript_hash,
        std::span<std::uint16_t const> offered_schemes, std::span<std::uint8_t const> handshake_message)
        -> std::expected<void,CertificateVerifyError>;
}
