export module plugin.tailscale.cert_client;
import std;
import plugin.tailscale.services;
import plugin.tailscale.control;
import plugin.tailscale.map_session;

export namespace tailscale::cert_client {
    using Clock = std::chrono::steady_clock;

    inline constexpr std::uint16_t default_capability_version = 148;
    inline constexpr std::string_view set_dns_path = "/machine/set-dns";
    inline constexpr std::string_view id_token_path = "/machine/id-token";
    inline constexpr std::string_view acme_challenge_prefix = "_acme-challenge.";
    inline constexpr std::size_t max_control_reply_bytes = 16384;

    enum class Error : std::uint8_t {
        invalid_domain,
        domain_not_allowed,
        invalid_request,
        invalid_key,
        http_status,
        transport,
        timeout,
        size,
        json,
        schema,
    };

    struct Failure {
        Error error;
        unsigned status = 0;
        auto operator==(Failure const&) const -> bool = default;
    };

    struct SetDnsRequest {
        control::NodePublic node_key;
        std::string name;
        std::string type = "TXT";
        std::string value;
        std::uint16_t version = default_capability_version;
        auto operator==(SetDnsRequest const&) const -> bool = default;
    };

    struct IdTokenRequest {
        control::NodePublic node_key;
        std::string audience;
        std::uint16_t cap_version = default_capability_version;
        auto operator==(IdTokenRequest const&) const -> bool = default;
    };

    struct IdTokenResponse {
        std::string id_token;
        auto operator==(IdTokenResponse const&) const -> bool = default;
    };

    // Cached PEM TLS certificate + private key with secure key cleansing on destruction.
    struct CachedCertificate {
        std::string cert_pem;
        std::string key_pem;
        std::int64_t not_before_epoch = 0;
        std::int64_t not_after_epoch = 0;
        std::vector<std::string> domains;

        CachedCertificate() = default;
        CachedCertificate(CachedCertificate const&) = default;
        auto operator=(CachedCertificate const& other) -> CachedCertificate& {
            if (this != &other) {
                cleanse();
                cert_pem = other.cert_pem;
                key_pem = other.key_pem;
                not_before_epoch = other.not_before_epoch;
                not_after_epoch = other.not_after_epoch;
                domains = other.domains;
            }
            return *this;
        }
        CachedCertificate(CachedCertificate&& other) noexcept
            : cert_pem(std::move(other.cert_pem)),
              key_pem(std::move(other.key_pem)),
              not_before_epoch(other.not_before_epoch),
              not_after_epoch(other.not_after_epoch),
              domains(std::move(other.domains)) {}
        auto operator=(CachedCertificate&& other) noexcept -> CachedCertificate& {
            if (this != &other) {
                cleanse();
                cert_pem = std::move(other.cert_pem);
                key_pem = std::move(other.key_pem);
                not_before_epoch = other.not_before_epoch;
                not_after_epoch = other.not_after_epoch;
                domains = std::move(other.domains);
            }
            return *this;
        }
        ~CachedCertificate() { cleanse(); }

        auto cleanse() noexcept -> void {
            if (!key_pem.empty()) {
                crypto::cleanse({reinterpret_cast<std::uint8_t*>(key_pem.data()), key_pem.size()});
                key_pem.clear();
            }
        }

        [[nodiscard]] auto valid_at(std::int64_t now_epoch,
                                    std::int64_t min_validity_seconds = 0) const noexcept -> bool {
            if (cert_pem.empty() || key_pem.empty() || not_after_epoch <= not_before_epoch) return false;
            if (now_epoch < not_before_epoch || now_epoch >= not_after_epoch || min_validity_seconds < 0) return false;
            auto remaining = static_cast<std::uint64_t>(not_after_epoch) - static_cast<std::uint64_t>(now_epoch);
            return static_cast<std::uint64_t>(min_validity_seconds) <= remaining;
        }
    };

    // Normalizes and validates a certificate domain (exact FQDN or single leading wildcard "*.foo.ts.net").
    [[nodiscard]] auto normalize_cert_domain(std::string_view domain) noexcept
        -> std::expected<std::string, Failure>;

    // Computes the ACME DNS-01 TXT record name ("_acme-challenge.<base-domain>").
    [[nodiscard]] auto acme_challenge_name(std::string_view domain) noexcept
        -> std::expected<std::string, Failure>;

    // Encodes tailcfg.SetDNSRequest JSON for POST /machine/set-dns over the TS2021 Noise H2 channel.
    [[nodiscard]] auto encode_set_dns_request(SetDnsRequest const& request) noexcept
        -> std::expected<std::string, Failure>;

    // Validates HTTP status (must be 200) and decodes tailcfg.SetDNSResponse JSON.
    [[nodiscard]] auto parse_set_dns_response(unsigned status, std::span<std::uint8_t const> body) noexcept
        -> std::expected<void, Failure>;

    // Encodes tailcfg.TokenRequest JSON for POST /machine/id-token over the TS2021 Noise H2 channel.
    [[nodiscard]] auto encode_id_token_request(IdTokenRequest const& request) noexcept
        -> std::expected<std::string, Failure>;

    // Validates HTTP status (must be 200) and decodes tailcfg.TokenResponse JSON.
    [[nodiscard]] auto parse_id_token_response(unsigned status, std::span<std::uint8_t const> body) noexcept
        -> std::expected<IdTokenResponse, Failure>;

    // Thread-safe Tailscale certificate-domain policy & cache coordinator ready to wire
    // into ACME DNS-01 (/machine/set-dns) and Nexus's `certificate-provider` `tailscale`.
    class CertCoordinator {
        mutable std::mutex mutex_;
        std::vector<std::string> allowed_domains_;
        std::map<std::string, CachedCertificate> cache_;
        std::uint64_t generation_ = 0;

        [[nodiscard]] auto domain_allowed_locked(std::string_view normalized) const noexcept -> bool;
    public:
        CertCoordinator() = default;
        ~CertCoordinator() { clear(); }
        CertCoordinator(CertCoordinator const&) = delete;
        auto operator=(CertCoordinator const&) -> CertCoordinator& = delete;

        auto sync_from_state(map_session::State const& state) -> std::uint64_t;
        auto update_cert_domains(std::span<std::string const> domains) -> std::uint64_t;
        auto clear() noexcept -> void;

        [[nodiscard]] auto generation() const noexcept -> std::uint64_t;
        [[nodiscard]] auto cert_domains() const -> std::vector<std::string>;
        [[nodiscard]] auto is_domain_allowed(std::string_view domain) const -> bool;

        // Validates domain authorization against live CertDomains and constructs a
        // ready-to-send /machine/set-dns TXT request for ACME DNS-01 validation.
        [[nodiscard]] auto prepare_dns01_request(std::string_view domain, std::string_view txt_value,
                                                 control::NodePublic const& node_key,
                                                 std::uint16_t version = default_capability_version) const
            -> std::expected<SetDnsRequest, Failure>;

        [[nodiscard]] auto store_certificate(std::string_view domain, CachedCertificate cert)
            -> std::expected<void, Failure>;

        // Looks up a valid cached certificate for an incoming TLS ClientHello SNI
        // (matching exact or wildcard "*.parent" entries authorized by CertDomains).
        [[nodiscard]] auto get_certificate(std::string_view sni, std::int64_t now_epoch,
                                           std::int64_t min_validity_seconds = 0) const
            -> std::optional<CachedCertificate>;

        [[nodiscard]] auto needs_renewal(std::string_view domain, std::int64_t now_epoch,
                                         std::int64_t renew_before_seconds = 14 * 86400) const -> bool;
    };
}
