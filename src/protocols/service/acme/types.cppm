export module acme.types;
import std;
import crypto;
import functional;

export namespace acme {
    enum class ChallengeType : std::uint8_t { http01, tls_alpn01, dns01 };
    enum class KeyType : std::uint8_t { p256, p384 };

    struct EabCredentials {
        std::string kid;
        std::vector<std::uint8_t> hmac_key;

        EabCredentials() = default;
        EabCredentials(std::string k, std::vector<std::uint8_t> key)
            : kid(std::move(k)), hmac_key(std::move(key)) {}
        EabCredentials(EabCredentials const&) = default;
        auto operator=(EabCredentials const& other) -> EabCredentials& {
            if (this != &other) {
                cleanse();
                kid = other.kid;
                hmac_key = other.hmac_key;
            }
            return *this;
        }
        EabCredentials(EabCredentials&& other) noexcept
            : kid(std::move(other.kid)), hmac_key(std::move(other.hmac_key)) {}
        auto operator=(EabCredentials&& other) noexcept -> EabCredentials& {
            if (this != &other) {
                cleanse();
                kid = std::move(other.kid);
                hmac_key = std::move(other.hmac_key);
            }
            return *this;
        }
        ~EabCredentials() { cleanse(); }

        auto cleanse() noexcept -> void {
            if (!hmac_key.empty()) crypto::cleanse(hmac_key);
        }
    };

    struct AcmeConfig {
        std::string directory_url;
        std::vector<std::string> domains;
        std::string email;
        ChallengeType challenge = ChallengeType::http01;
        std::filesystem::path state_dir;
        std::int64_t renew_before_seconds = 30 * 24 * 3600;
        std::uint32_t max_poll_attempts = 64;
        std::uint32_t poll_initial_backoff_ms = 250;
        std::uint32_t poll_max_backoff_ms = 5000;
        std::uint32_t poll_deadline_ms = 120000;
        KeyType key_type = KeyType::p256;
        std::optional<EabCredentials> eab;
    };

    struct AcmeDirectory {
        std::string new_nonce;
        std::string new_account;
        std::string new_order;
    };

    struct AcmeChallenge {
        ChallengeType type = ChallengeType::http01;
        std::string url;
        std::string token;
        std::string status;
        std::string key_authorization;
    };

    struct AcmeOrder {
        std::string url;
        std::string status;
        std::string finalize_url;
        std::vector<std::string> authorizations;
    };

    struct CertificateBundle {
        std::string cert_pem;
        std::string key_pem;
        std::int64_t not_before_epoch = 0;
        std::int64_t not_after_epoch = 0;
        std::vector<std::string> domains;

        CertificateBundle() = default;
        CertificateBundle(std::string cert, std::string key, std::int64_t nb = 0, std::int64_t na = 0,
                          std::vector<std::string> doms = {})
            : cert_pem(std::move(cert)), key_pem(std::move(key)),
              not_before_epoch(nb), not_after_epoch(na), domains(std::move(doms)) {}
        CertificateBundle(CertificateBundle const&) = default;
        auto operator=(CertificateBundle const& other) -> CertificateBundle& {
            if (this != &other) {
                cleanse();
                cert_pem = other.cert_pem; key_pem = other.key_pem;
                not_before_epoch = other.not_before_epoch; not_after_epoch = other.not_after_epoch;
                domains = other.domains;
            }
            return *this;
        }
        CertificateBundle(CertificateBundle&& other) noexcept
            : cert_pem(std::move(other.cert_pem)), key_pem(std::move(other.key_pem)),
              not_before_epoch(other.not_before_epoch), not_after_epoch(other.not_after_epoch),
              domains(std::move(other.domains)) {}
        auto operator=(CertificateBundle&& other) noexcept -> CertificateBundle& {
            if (this != &other) {
                cleanse();
                cert_pem = std::move(other.cert_pem); key_pem = std::move(other.key_pem);
                not_before_epoch = other.not_before_epoch; not_after_epoch = other.not_after_epoch;
                domains = std::move(other.domains);
            }
            return *this;
        }
        ~CertificateBundle() { cleanse(); }

        auto cleanse() noexcept -> void {
            if (!key_pem.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(key_pem.data()), key_pem.size()});
        }
    };

    struct HttpRequest {
        std::string_view method;
        std::string_view url;
        std::string_view content_type;
        std::string_view body;
        std::vector<std::pair<std::string, std::string>> headers{};
    };

    struct HttpResponse {
        unsigned status = 0;
        std::string replay_nonce;
        std::string location;
        std::string body;
    };

    using HttpExchangeFn = functional::function_ref<std::expected<HttpResponse, std::string>(HttpRequest const&)>;

    struct ChallengeHooks {
        std::optional<functional::function_ref<bool(std::string_view token, std::string_view key_auth)>> publish_http01;
        std::optional<functional::function_ref<bool(std::string_view domain, std::string_view cert_pem, std::string_view key_pem)>> publish_alpn01;
        std::optional<functional::function_ref<bool(std::string_view domain, std::string_view txt_value)>> publish_dns01;
        std::optional<functional::function_ref<bool(std::string_view domain, std::string_view txt_value)>> wait_dns01_propagation;
        std::optional<functional::function_ref<std::expected<void, std::string>(CertificateBundle const&)>> publish_certificate;
        std::optional<functional::function_ref<void()>> cleanup;
    };
}
