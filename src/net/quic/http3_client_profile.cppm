export module quic.http3_client_profile;
import std;
import quic.tls_client;
import quic.optional_client_resumption;
import quic.ech_config;
import quic.transport_options;
import tls.profiles;
import tls.fingerprint;
import tls.certificate_trust;
import platform.ip_address;
import corosio;

export namespace quic {
#ifdef NEXUS_QUIC_RESUMPTION
    using Http3TicketCache = SharedResumptionCache<>;
    inline constexpr bool http3_ticket_recovery = true;
#else
    struct Http3TicketCache {};
    inline constexpr bool http3_ticket_recovery = false;
#endif

    class Http3ClientProfile {
        tls::ClientProfile tls_;
        std::string authority_;
        TransportOptions options_;
        tls::Fingerprint fingerprint_ = tls::Fingerprint::native;
        std::optional<tls::PinnedSpki> pinned_spki_;
#ifdef NEXUS_QUIC_RESUMPTION
        std::shared_ptr<Http3TicketCache> tickets_;
        std::optional<platform::IpAddress> ip_identity_;
#endif

        Http3ClientProfile(tls::ClientProfile tls, std::string authority, TransportOptions options,
            tls::Fingerprint fingerprint, std::shared_ptr<Http3TicketCache> tickets,
            std::optional<tls::PinnedSpki> pinned);

    public:
        ~Http3ClientProfile() = default;
        Http3ClientProfile(Http3ClientProfile&&) = default;
        Http3ClientProfile(Http3ClientProfile const&) = delete;
        auto operator=(Http3ClientProfile const&) -> Http3ClientProfile& = delete;

        class CertificatePolicy {
            Http3ClientProfile const& profile_;
        public:
            explicit CertificatePolicy(Http3ClientProfile const& p) noexcept : profile_(p) {}
            auto operator()(std::span<std::span<std::uint8_t const> const> chain) const
                -> std::expected<void, tls::CertificateTrustError>;
            auto verify_outer_dns(std::span<std::span<std::uint8_t const> const> chain, std::string_view dns_name) const
                -> std::expected<void, tls::CertificateTrustError>;
        };

#ifdef NEXUS_QUIC_RESUMPTION
        using Tls = SelectableTlsClient<CertificatePolicy, Http3TicketCache>;
#else
        using Tls = TlsClient<CertificatePolicy>;
#endif

        static auto create(tls::ClientProfile const& tls, std::string_view authority, TransportOptions options,
            tls::Fingerprint fingerprint = tls::Fingerprint::native,
            std::shared_ptr<Http3TicketCache> tickets = {},
            std::optional<tls::PinnedSpki> pinned = {}) -> Http3ClientProfile;

        [[nodiscard]] auto tls_client(corosio::endpoint const& peer, EchConfig const* ech) const
            -> std::expected<std::unique_ptr<Tls>, std::string>;

        [[nodiscard]] auto authority() const noexcept -> std::string_view { return authority_; }
        [[nodiscard]] auto transport() const noexcept -> TransportOptions const& { return options_; }
        [[nodiscard]] auto resumption_enabled() const noexcept -> bool {
#ifdef NEXUS_QUIC_RESUMPTION
            return static_cast<bool>(tickets_) && tls_.certificate_pins.empty() && !pinned_spki_;
#else
            return false;
#endif
        }
    };
}
