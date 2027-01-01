export module tls.certificate_trust;
import std;

export namespace tls {
    enum class CertificateTrustError { invalid_input, invalid_certificate, verification_failed, crypto_error };
    enum class PeerNameKind { dns, ip };
    enum class TrustBundleError { invalid_input, invalid_pem, invalid_certificate, limit_exceeded, io_error };

    // Immutable DER trust-anchor bundle with precomputed non-owning views.
    // Shared across TLS/QUIC/VLESS outbounds via SharedTrustAnchors without copying DER bytes.
    struct TrustAnchors {
        std::vector<std::vector<std::uint8_t>> certificates;
        std::vector<std::span<std::uint8_t const>> views;
        std::size_t total_bytes = 0;
        std::uint64_t cache_id = 0;
        bool valid_limits = false;

        TrustAnchors() = default;
        explicit TrustAnchors(std::vector<std::vector<std::uint8_t>> certs);
        TrustAnchors(TrustAnchors const&) = delete;
        auto operator=(TrustAnchors const&) -> TrustAnchors& = delete;
        TrustAnchors(TrustAnchors&&) = delete;
        auto operator=(TrustAnchors&&) -> TrustAnchors& = delete;
    };
    using SharedTrustAnchors = std::shared_ptr<TrustAnchors const>;

    [[nodiscard]] auto make_shared_trust_anchors(std::vector<std::vector<std::uint8_t>> certificates) -> SharedTrustAnchors;
    [[nodiscard]] auto make_shared_trust_anchors(std::span<std::span<std::uint8_t const> const> certificates) -> SharedTrustAnchors;
    [[nodiscard]] auto trust_anchor_views(SharedTrustAnchors const& anchors) noexcept -> std::span<std::span<std::uint8_t const> const>;

    // CERTIFICATE-only PEM bundle; each decoded block must contain exactly one certificate.
    // Returned DER owns its bytes. No partial result on error.
    [[nodiscard]] auto parse_trust_bundle(std::string_view pem) -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError>;
    // Cached immutable shared loader keyed by canonical inode/stat metadata + content hash.
    [[nodiscard]] auto load_shared_trust_bundle(std::string_view path) -> std::expected<SharedTrustAnchors, TrustBundleError>;
    // Cached immutable system root trust store (POSIX CA bundle files / SSL_CERT_FILE, macOS/Windows store).
    [[nodiscard]] auto load_shared_system_trust_bundle() -> std::expected<SharedTrustAnchors, TrustBundleError>;
    // Linux regular file, read through one descriptor; symlinks are allowed for system bundles.
    [[nodiscard]] auto load_trust_bundle(std::string_view path) -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError>;
    // System root trust store (POSIX CA bundle files / SSL_CERT_FILE, Windows ROOT store).
    [[nodiscard]] auto load_system_trust_bundle() -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError>;
    // DER leaf followed by untrusted intermediates; trust anchors are explicitly supplied DER.
    // DNS names are ASCII; IP names are binary (4 or 16 bytes). The caller supplies POSIX time.
    // Uses TLS server purpose, SAN-only identity, up to 16 presented certificates and 1024 anchors;
    // the verified path has a maximum depth of 8 intermediates.
    // Does not check revocation, CertificateVerify, Finished, or handshake ordering.
    [[nodiscard]] auto verify_server_certificate_chain(
        std::span<std::span<std::uint8_t const> const> chain,
        std::span<std::span<std::uint8_t const> const> anchors,
        PeerNameKind name_kind, std::span<std::uint8_t const> name, std::int64_t verification_time,
        std::span<std::array<std::uint8_t,32> const> pins={})
        -> std::expected<void, CertificateTrustError>;
    [[nodiscard]] auto verify_server_certificate_chain(
        std::span<std::span<std::uint8_t const> const> chain,
        SharedTrustAnchors const& anchors,
        PeerNameKind name_kind, std::span<std::uint8_t const> name, std::int64_t verification_time,
        std::span<std::array<std::uint8_t,32> const> pins={})
        -> std::expected<void, CertificateTrustError>;
    // Immutable, pre-validated SPKI public-key pin for zero-overhead handshake verification.
    class PinnedSpki {
        std::vector<std::uint8_t> der_;
        std::uint16_t signature_scheme_ = 0;
        PinnedSpki(std::vector<std::uint8_t> der, std::uint16_t scheme) noexcept
            : der_(std::move(der)), signature_scheme_(scheme) {}
    public:
        [[nodiscard]] static auto from_der(std::span<std::uint8_t const> spki_der)
            -> std::expected<PinnedSpki, CertificateTrustError>;
        [[nodiscard]] static auto parse(std::string_view input)
            -> std::expected<PinnedSpki, CertificateTrustError>;
        [[nodiscard]] auto der() const noexcept -> std::span<std::uint8_t const> { return der_; }
        [[nodiscard]] auto required_signature_scheme() const noexcept -> std::uint16_t { return signature_scheme_; }
    };
    // Parse PEM ("-----BEGIN PUBLIC KEY-----") or raw RFC 4648 base64 SubjectPublicKeyInfo (SPKI)
    // DER into canonical DER bytes. Enforces <= 16 KiB raw input (including PEM framing/whitespace),
    // exact DER consumption, canonical round-trip (uncompressed EC points per RFC 8422), and
    // structural non-degeneracy checks (rsaEncryption 2048..8192 with odd e in 65537..2^33-1,
    // EC P-256/P-384/P-521, on-curve non-torsion Ed25519, ML-DSA-44/65/87 with non-degenerate t1).
    [[nodiscard]] auto parse_spki_public_key_der(std::string_view input)
        -> std::expected<std::vector<std::uint8_t>, CertificateTrustError>;
    // Validate canonical SPKI DER bytes and return the required TLS 1.3 signature scheme ID.
    [[nodiscard]] auto spki_required_signature_scheme(std::span<std::uint8_t const> spki_der)
        -> std::expected<std::uint16_t, CertificateTrustError>;
    // Validate canonical SPKI DER bytes with exact d2i_PUBKEY/i2d_PUBKEY round-trip and key policy.
    [[nodiscard]] auto validate_spki_public_key_der(std::span<std::uint8_t const> spki_der)
        -> std::expected<void, CertificateTrustError>;
    // Parse a single DER X.509 certificate (<= 1 MiB, exact consumption) and extract its SPKI DER.
    [[nodiscard]] auto extract_certificate_spki_der(std::span<std::uint8_t const> certificate_der)
        -> std::expected<std::vector<std::uint8_t>, CertificateTrustError>;
    // Independent leaf SPKI public-key verification (skips WebPKI CA chain and SNI/SAN checks).
    // Callers must still perform TLS CertificateVerify and Finished verification afterwards.
    [[nodiscard]] auto verify_server_certificate_spki(
        std::span<std::span<std::uint8_t const> const> chain,
        PinnedSpki const& expected_spki)
        -> std::expected<void, CertificateTrustError>;
    [[nodiscard]] auto verify_server_certificate_spki(
        std::span<std::span<std::uint8_t const> const> chain,
        std::span<std::uint8_t const> expected_spki_der)
        -> std::expected<void, CertificateTrustError>;
}

export namespace tls::detail {
    struct ParsedTrustBundle {
        std::vector<std::vector<std::uint8_t>> certificates;
        bool had_duplicates = false;
    };
    [[nodiscard]] auto parse_trust_bundle_raw(std::string_view pem, bool skip_duplicates)
        -> std::expected<ParsedTrustBundle, TrustBundleError>;
    [[nodiscard]] auto load_os_system_trust_bundle_raw()
        -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError>;
    [[nodiscard]] auto os_delegated_anchor_view() noexcept -> std::span<std::uint8_t const>;
    [[nodiscard]] auto is_os_delegated_anchor(std::span<std::uint8_t const> anchor) noexcept -> bool;
    [[nodiscard]] auto make_os_delegated_trust_anchors() -> SharedTrustAnchors;
    [[nodiscard]] auto os_delegated_trust_fingerprint() -> std::optional<std::array<std::uint8_t, 32>>;
    [[nodiscard]] auto verify_server_certificate_chain_os(
        std::span<std::span<std::uint8_t const> const> chain,
        PeerNameKind kind, std::span<std::uint8_t const> name, std::int64_t now)
        -> std::expected<std::vector<std::vector<std::uint8_t>>, CertificateTrustError>;
}
