export module tls.client_credential;
export import tls.server_credential;
export import crypto;
import std;

export namespace tls {
    enum class ClientCredentialError {
        invalid_certificate,
        invalid_private_key,
        key_mismatch,
        unsupported_key,
        invalid_transcript,
        invalid_state,
        crypto_error,
        io_error
    };

    // Owns a validated client certificate chain + matching private key for TLS 1.3 and TLS 1.2 mTLS.
    // Supports ECDSA P-256/P-384/P-521, Ed25519, RSA-PSS, RSA PKCS#1 v1.5 (TLS 1.2), and ML-DSA.
    class ClientCredential {
        std::optional<ServerCredential> inner_;
        explicit ClientCredential(ServerCredential&& inner) noexcept;
    public:
        static constexpr std::size_t max_certificate_list_size = ServerCredential::max_certificate_list_size;
        ~ClientCredential() noexcept;
        ClientCredential(ClientCredential const&) = delete;
        auto operator=(ClientCredential const&) -> ClientCredential& = delete;
        ClientCredential(ClientCredential&&) noexcept;
        auto operator=(ClientCredential&&) noexcept -> ClientCredential&;

        // One DER leaf certificate and one unencrypted DER private key.
        [[nodiscard]] static auto create(std::span<std::uint8_t const> certificate, std::span<std::uint8_t const> private_key)
            -> std::expected<ClientCredential, ClientCredentialError>;
        // DER leaf or PEM leaf-first chain, and DER or PEM unencrypted private key.
        [[nodiscard]] static auto create_file_contents(std::span<std::uint8_t const> certificate, std::span<std::uint8_t const> private_key)
            -> std::expected<ClientCredential, ClientCredentialError>;
        // Inline PEM certificate chain and PEM private key strings.
        [[nodiscard]] static auto create_pem(std::string_view certificate_pem, std::string_view private_key_pem)
            -> std::expected<ClientCredential, ClientCredentialError>;
        // Loads certificate PEM/DER file and private key file (owner-only permissions, cleansed on release).
        [[nodiscard]] static auto load_files(std::string_view certificate_path, std::string_view private_key_path)
            -> std::expected<ClientCredential, ClientCredentialError>;

        [[nodiscard]] auto clone() const -> std::expected<ClientCredential, ClientCredentialError>;
        [[nodiscard]] auto valid() const noexcept -> bool;
        [[nodiscard]] auto scheme() const noexcept -> std::optional<std::uint16_t>;
        [[nodiscard]] auto signature_schemes() const noexcept -> std::span<std::uint16_t const>;
        [[nodiscard]] auto tls12_signature_schemes() const noexcept -> std::span<std::uint16_t const>;
        [[nodiscard]] auto tls12_certificate_type() const noexcept -> std::uint8_t;
        [[nodiscard]] auto max_signature_size() const noexcept -> std::optional<std::size_t>;
        [[nodiscard]] auto certificate() const noexcept -> std::span<std::uint8_t const>;
        [[nodiscard]] auto chain() const noexcept -> std::span<crypto::Bytes const>;

        // Picks the best signature scheme supported by this credential and offered by peer CertificateRequest.
        [[nodiscard]] auto select_tls13_scheme(std::span<std::uint16_t const> peer_schemes) const noexcept -> std::optional<std::uint16_t>;
        [[nodiscard]] auto select_tls12_scheme(std::span<std::uint8_t const> certificate_types,
            std::span<std::uint16_t const> peer_schemes) const noexcept -> std::optional<std::uint16_t>;

        // Encodes complete TLS 1.3 Certificate handshake message echoing request_context.
        [[nodiscard]] auto encode_tls13_certificate(std::span<std::uint8_t const> request_context) const
            -> std::expected<crypto::Bytes, ClientCredentialError>;
        // Produces complete TLS 1.3 client CertificateVerify handshake message.
        [[nodiscard]] auto sign_tls13(std::uint16_t scheme, crypto::Hash hash, std::span<std::uint8_t const> transcript_hash) const
            -> std::expected<crypto::Bytes, ClientCredentialError>;

        // Encodes complete TLS 1.2 Certificate handshake message.
        [[nodiscard]] auto encode_tls12_certificate() const
            -> std::expected<crypto::Bytes, ClientCredentialError>;
        // Produces complete TLS 1.2 client CertificateVerify handshake message over raw handshake messages.
        [[nodiscard]] auto sign_tls12(std::uint16_t scheme, std::span<std::uint8_t const> handshake_messages) const
            -> std::expected<crypto::Bytes, ClientCredentialError>;
    };

    using SharedClientCredential = std::shared_ptr<ClientCredential const>;

    [[nodiscard]] auto make_shared_client_credential(ClientCredential&& credential) -> SharedClientCredential;
    [[nodiscard]] auto encode_empty_tls13_certificate(std::span<std::uint8_t const> request_context)
        -> std::expected<crypto::Bytes, ClientCredentialError>;
    [[nodiscard]] auto encode_empty_tls12_certificate() -> crypto::Bytes;
}
