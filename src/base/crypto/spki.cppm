export module crypto.spki;
import std;

export namespace crypto {
    enum class SpkiError : std::uint8_t {
        invalid_input,
        crypto_error,
    };

    // Validates canonical SubjectPublicKeyInfo DER (RSA 2048..8192 non-prime/non-square,
    // ECDSA P-256/P-384/P-521 on-curve, Ed25519 canonical non-torsion on-curve,
    // ML-DSA-44/65/87 non-degenerate t1) and returns its required TLS 1.3 signature scheme.
    [[nodiscard]] auto validate_spki_der_scheme(std::span<std::uint8_t const> spki_der)
        -> std::expected<std::uint16_t, SpkiError>;
}
