export module tls.mtls;
export import crypto;
export import memory.budget;
export import tls.certificate_trust;
export import functional;
import std;

export namespace tls {
    enum class ClientCertMode : std::uint8_t { none, optional, require };

    using ClientCertificateVerifier =
        functional::copyable_function<bool(std::span<std::span<std::uint8_t const> const>) const>;

    struct VerifiedPeerCertificate {
        // Declared first so buffers free before releasing budget_reservation.
        std::optional<memory::Budget::Reservation> budget_reservation;
        crypto::Bytes leaf_der;
        std::vector<crypto::Bytes> chain_der;
        std::array<std::uint8_t, 32> sha256_fingerprint{};
        std::string common_name;
        crypto::Bytes subject_der;

        VerifiedPeerCertificate() noexcept = default;
        VerifiedPeerCertificate(VerifiedPeerCertificate const&) = delete;
        auto operator=(VerifiedPeerCertificate const&) -> VerifiedPeerCertificate& = delete;
        VerifiedPeerCertificate(VerifiedPeerCertificate&&) noexcept = default;
        auto operator=(VerifiedPeerCertificate&& other) noexcept -> VerifiedPeerCertificate& {
            if (this != &other) {
                crypto::Bytes{}.swap(leaf_der);
                std::vector<crypto::Bytes>{}.swap(chain_der);
                std::string{}.swap(common_name);
                crypto::Bytes{}.swap(subject_der);
                budget_reservation = std::move(other.budget_reservation);
                leaf_der = std::move(other.leaf_der);
                chain_der = std::move(other.chain_der);
                sha256_fingerprint = other.sha256_fingerprint;
                common_name = std::move(other.common_name);
                subject_der = std::move(other.subject_der);
            }
            return *this;
        }
    };

    struct ServerClientAuthConfig {
        ClientCertMode mode = ClientCertMode::none;
        SharedTrustAnchors client_ca_anchors{};
        ClientCertificateVerifier verifier{};
        std::vector<std::uint16_t> signature_algorithms{};
        std::vector<crypto::Bytes> certificate_authorities{};
        bool advertise_ca_names = false;
        std::optional<std::int64_t> verification_time = std::nullopt;
        std::vector<std::array<std::uint8_t, 32>> certificate_pins{};

        [[nodiscard]] auto enabled() const noexcept -> bool { return mode != ClientCertMode::none; }
        [[nodiscard]] auto valid() const noexcept -> bool;
    };

    enum class CertificateRequestError {
        malformed,
        duplicate_extension,
        missing_signature_algorithms,
        too_large,
        unsupported_scheme
    };

    struct Tls13CertificateRequest {
        crypto::Bytes context;
        std::vector<std::uint16_t> signature_algorithms;
        std::vector<crypto::Bytes> certificate_authorities;
    };

    struct Tls12CertificateRequest {
        std::vector<std::uint8_t> certificate_types;
        std::vector<std::uint16_t> signature_algorithms;
        std::vector<crypto::Bytes> certificate_authorities;
    };

    [[nodiscard]] auto default_client_signature_schemes() noexcept -> std::span<std::uint16_t const>;

    // Parses a complete TLS 1.3 CertificateRequest handshake message (type 13, including 4-byte header).
    [[nodiscard]] auto parse_tls13_certificate_request(std::span<std::uint8_t const> wire)
        -> std::expected<Tls13CertificateRequest, CertificateRequestError>;
    // Encodes a complete TLS 1.3 CertificateRequest handshake message (type 13, including 4-byte header).
    [[nodiscard]] auto encode_tls13_certificate_request(
        std::span<std::uint16_t const> signature_algorithms,
        std::span<crypto::Bytes const> certificate_authorities = {},
        std::span<std::uint8_t const> context = {})
        -> std::expected<crypto::Bytes, CertificateRequestError>;

    // Parses a TLS 1.2 CertificateRequest handshake body (excluding 4-byte handshake header).
    [[nodiscard]] auto parse_tls12_certificate_request(std::span<std::uint8_t const> body)
        -> std::expected<Tls12CertificateRequest, CertificateRequestError>;
    // Encodes a complete TLS 1.2 CertificateRequest handshake message (type 13, including 4-byte header).
    [[nodiscard]] auto encode_tls12_certificate_request(
        std::span<std::uint8_t const> certificate_types,
        std::span<std::uint16_t const> signature_algorithms,
        std::span<crypto::Bytes const> certificate_authorities = {})
        -> std::expected<crypto::Bytes, CertificateRequestError>;

    // Verifies a client certificate chain against CA anchors using TLS client auth purpose (X509_PURPOSE_SSL_CLIENT).
    [[nodiscard]] auto verify_client_certificate_chain(
        std::span<std::span<std::uint8_t const> const> chain,
        std::span<std::span<std::uint8_t const> const> anchors,
        std::int64_t verification_time,
        std::span<std::array<std::uint8_t, 32> const> pins = {})
        -> std::expected<void, CertificateTrustError>;

    // Verifies that the leaf certificate (chain[0]) is time-valid and its DER or SPKI matches one of the SHA-256 pins.
    [[nodiscard]] auto verify_client_certificate_pins(
        std::span<std::span<std::uint8_t const> const> chain,
        std::span<std::array<std::uint8_t, 32> const> pins,
        std::optional<std::int64_t> verification_time = std::nullopt)
        -> std::expected<void, CertificateTrustError>;

    // Logical retained byte size of a decoded VerifiedPeerCertificate for memory budget accounting.
    [[nodiscard]] inline auto peer_certificate_charge(VerifiedPeerCertificate const& cert) noexcept -> std::size_t {
        std::size_t total = cert.leaf_der.size() + cert.subject_der.size() + cert.common_name.size()
            + cert.chain_der.size() * sizeof(crypto::Bytes);
        for (auto const& item : cert.chain_der) total += item.size();
        return total;
    }

    // Extracts DER chain, SHA-256 fingerprint, Subject DER, and Subject CN from a verified client certificate chain.
    [[nodiscard]] auto extract_peer_certificate_info(std::span<std::span<std::uint8_t const> const> chain)
        -> std::expected<VerifiedPeerCertificate, CertificateTrustError>;

    // Extracts DER Subject Distinguished Names from a trust anchor bundle for CertificateRequest ext 47.
    [[nodiscard]] auto extract_ca_subject_dns(SharedTrustAnchors const& anchors) -> std::vector<crypto::Bytes>;
}
