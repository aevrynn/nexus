export module acme.jws;
import std;
import crypto;
export import acme.types;

export namespace acme {
    [[nodiscard]] auto base64url_encode(std::span<std::uint8_t const> bytes) -> std::string;
    [[nodiscard]] auto base64url_decode(std::string_view text) -> std::expected<std::vector<std::uint8_t>, std::string>;
    [[nodiscard]] auto sha256_bytes(std::span<std::uint8_t const> bytes) -> std::expected<std::array<std::uint8_t, 32>, std::string>;

    class EcAccountKey {
        std::string private_pem_;
        KeyType key_type_ = KeyType::p256;
        std::vector<std::uint8_t> x_{};
        std::vector<std::uint8_t> y_{};
        EcAccountKey(std::string pem, KeyType kt, std::vector<std::uint8_t> x, std::vector<std::uint8_t> y) noexcept
            : private_pem_(std::move(pem)), key_type_(kt), x_(std::move(x)), y_(std::move(y)) {}
        auto cleanse() noexcept -> void {
            if (!private_pem_.empty())
                crypto::cleanse({reinterpret_cast<std::uint8_t*>(private_pem_.data()), private_pem_.size()});
        }
    public:
        EcAccountKey(EcAccountKey const&) = default;
        auto operator=(EcAccountKey const& other) -> EcAccountKey& {
            if (this != &other) { cleanse(); private_pem_ = other.private_pem_; key_type_ = other.key_type_; x_ = other.x_; y_ = other.y_; }
            return *this;
        }
        EcAccountKey(EcAccountKey&& other) noexcept
            : private_pem_(std::move(other.private_pem_)), key_type_(other.key_type_), x_(std::move(other.x_)), y_(std::move(other.y_)) {}
        auto operator=(EcAccountKey&& other) noexcept -> EcAccountKey& {
            if (this != &other) { cleanse(); private_pem_ = std::move(other.private_pem_); key_type_ = other.key_type_; x_ = std::move(other.x_); y_ = std::move(other.y_); }
            return *this;
        }
        ~EcAccountKey() { cleanse(); }
        [[nodiscard]] static auto generate(KeyType key_type) -> std::expected<EcAccountKey, std::string>;
        [[nodiscard]] static auto generate_p256() -> std::expected<EcAccountKey, std::string>;
        [[nodiscard]] static auto generate_p384() -> std::expected<EcAccountKey, std::string>;
        [[nodiscard]] static auto from_pem(std::string_view pem) -> std::expected<EcAccountKey, std::string>;
        [[nodiscard]] auto to_pem() const noexcept -> std::string_view { return private_pem_; }
        [[nodiscard]] auto key_type() const noexcept -> KeyType { return key_type_; }
        [[nodiscard]] auto jws_alg() const noexcept -> std::string_view { return key_type_ == KeyType::p384 ? "ES384" : "ES256"; }
        [[nodiscard]] auto jwk_json() const -> std::string;
        [[nodiscard]] auto jwk_thumbprint() const -> std::expected<std::string, std::string>;
        [[nodiscard]] auto key_authorization(std::string_view token) const -> std::expected<std::string, std::string>;
        [[nodiscard]] auto dns01_txt_value(std::string_view token) const -> std::expected<std::string, std::string>;
        [[nodiscard]] auto tls_alpn01_digest(std::string_view token) const -> std::expected<std::array<std::uint8_t, 32>, std::string>;
        [[nodiscard]] auto sign_raw(std::span<std::uint8_t const> msg) const -> std::expected<std::vector<std::uint8_t>, std::string>;
        [[nodiscard]] auto sign_es256_raw(std::span<std::uint8_t const> msg) const -> std::expected<std::array<std::uint8_t, 64>, std::string>;
    };

    [[nodiscard]] auto sign_jws(EcAccountKey const& key, std::string_view url, std::string_view nonce,
                                std::string_view payload_json, std::string_view kid = {}) -> std::expected<std::string, std::string>;
    [[nodiscard]] auto sign_eab_jws(EcAccountKey const& account_key, std::string_view new_account_url,
                                    std::string_view eab_kid, std::span<std::uint8_t const> eab_hmac_key)
        -> std::expected<std::string, std::string>;

    struct GeneratedCsr {
        std::string csr_der_base64url;
        std::string key_pem;
        GeneratedCsr() = default;
        GeneratedCsr(std::string csr, std::string key) : csr_der_base64url(std::move(csr)), key_pem(std::move(key)) {}
        GeneratedCsr(GeneratedCsr const&) = default;
        auto operator=(GeneratedCsr const& other) -> GeneratedCsr& {
            if (this != &other) { cleanse(); csr_der_base64url = other.csr_der_base64url; key_pem = other.key_pem; }
            return *this;
        }
        GeneratedCsr(GeneratedCsr&& other) noexcept
            : csr_der_base64url(std::move(other.csr_der_base64url)), key_pem(std::move(other.key_pem)) {}
        auto operator=(GeneratedCsr&& other) noexcept -> GeneratedCsr& {
            if (this != &other) { cleanse(); csr_der_base64url = std::move(other.csr_der_base64url); key_pem = std::move(other.key_pem); }
            return *this;
        }
        ~GeneratedCsr() { cleanse(); }
        auto cleanse() noexcept -> void {
            if (!key_pem.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(key_pem.data()), key_pem.size()});
        }
    };
    [[nodiscard]] auto generate_csr(std::span<std::string const> domains, KeyType key_type = KeyType::p256)
        -> std::expected<GeneratedCsr, std::string>;
    [[nodiscard]] auto generate_csr_p384(std::span<std::string const> domains) -> std::expected<GeneratedCsr, std::string>;

    struct AlpnValidationCert {
        std::string cert_pem;
        std::string key_pem;
        AlpnValidationCert() = default;
        AlpnValidationCert(std::string cert, std::string key) : cert_pem(std::move(cert)), key_pem(std::move(key)) {}
        AlpnValidationCert(AlpnValidationCert const&) = default;
        auto operator=(AlpnValidationCert const& other) -> AlpnValidationCert& {
            if (this != &other) { cleanse(); cert_pem = other.cert_pem; key_pem = other.key_pem; }
            return *this;
        }
        AlpnValidationCert(AlpnValidationCert&& other) noexcept
            : cert_pem(std::move(other.cert_pem)), key_pem(std::move(other.key_pem)) {}
        auto operator=(AlpnValidationCert&& other) noexcept -> AlpnValidationCert& {
            if (this != &other) { cleanse(); cert_pem = std::move(other.cert_pem); key_pem = std::move(other.key_pem); }
            return *this;
        }
        ~AlpnValidationCert() { cleanse(); }
        auto cleanse() noexcept -> void {
            if (!key_pem.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(key_pem.data()), key_pem.size()});
        }
    };
    [[nodiscard]] auto generate_alpn01_cert(std::string_view domain, std::array<std::uint8_t, 32> const& acme_digest)
        -> std::expected<AlpnValidationCert, std::string>;

    struct CertValidity {
        std::int64_t not_before_epoch = 0;
        std::int64_t not_after_epoch = 0;
    };
    [[nodiscard]] auto parse_cert_validity(std::string_view cert_pem) -> std::expected<CertValidity, std::string>;
    [[nodiscard]] auto extract_cert_sans(std::string_view cert_pem) -> std::expected<std::vector<std::string>, std::string>;
    [[nodiscard]] auto verify_cert_key_pair(std::string_view cert_pem, std::string_view key_pem)
        -> std::expected<CertValidity, std::string>;
}
