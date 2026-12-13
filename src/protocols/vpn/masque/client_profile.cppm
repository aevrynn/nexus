export module masque.client_profile;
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

export namespace masque {
#ifdef NEXUS_QUIC_RESUMPTION
    using HttpTicketCache=quic::SharedResumptionCache<>;
    inline constexpr bool http_ticket_recovery=true;
#else
    struct HttpTicketCache {};
    inline constexpr bool http_ticket_recovery=false;
#endif

    class ClientProfile {
        tls::ClientProfile tls_;
        std::string authority_;
        std::string bearer_header_;
        quic::TransportOptions options_;
        tls::Fingerprint fingerprint_ = tls::Fingerprint::native;
        std::optional<tls::PinnedSpki> remote_public_key_spki_;
#ifdef NEXUS_QUIC_RESUMPTION
        std::shared_ptr<HttpTicketCache> tickets_;
        std::optional<platform::IpAddress> ip_identity_;
#endif

        ClientProfile(tls::ClientProfile tls, std::string authority, std::string bearer_header,
                      quic::TransportOptions opts,tls::Fingerprint fp,
                      std::shared_ptr<HttpTicketCache> tickets={},
                      std::optional<tls::PinnedSpki> remote_public_key_spki={});

    public:
        ~ClientProfile();
        ClientProfile(ClientProfile const&) = delete;
        auto operator=(ClientProfile const&) -> ClientProfile& = delete;

        class CertificatePolicy {
            ClientProfile const& profile_;
        public:
            explicit CertificatePolicy(ClientProfile const& p) noexcept : profile_(p) {}
            auto operator()(std::span<std::span<std::uint8_t const> const> chain) const
                -> std::expected<void, tls::CertificateTrustError>;
            auto verify_outer_dns(std::span<std::span<std::uint8_t const> const> chain, std::string_view dns_name) const
                -> std::expected<void, tls::CertificateTrustError>;
        };

#ifdef NEXUS_QUIC_RESUMPTION
        using Tls=quic::SelectableTlsClient<CertificatePolicy,HttpTicketCache>;
#else
        using Tls=quic::TlsClient<CertificatePolicy>;
#endif

        static auto load(
            std::string_view server_name,
            std::string_view ca_file,
            std::string_view authority,
            std::string_view bearer_file,
            std::uint16_t key_share = 0x001d,
            bool hybrid_only = false,
            quic::TransportOptions options = {.enable_datagrams = true},
            tls::Fingerprint fingerprint = tls::Fingerprint::native,
            std::span<std::array<std::uint8_t,32> const> pins = {},
            std::span<std::uint8_t const> remote_public_key_spki = {}) -> std::expected<std::unique_ptr<ClientProfile>, std::string>;

        [[nodiscard]] auto tls_client(corosio::endpoint const& peer,quic::EchConfig const* ech) const
            -> std::expected<std::unique_ptr<Tls>,std::string>;

        auto authority() const noexcept -> std::string_view { return authority_; }
        auto authorization() const noexcept -> std::string_view { return bearer_header_; }
        auto transport() const noexcept -> quic::TransportOptions const& { return options_; }
        [[nodiscard]] auto resumption_enabled() const noexcept -> bool {
#ifdef NEXUS_QUIC_RESUMPTION
            return static_cast<bool>(tickets_) && tls_.certificate_pins.empty() && !remote_public_key_spki_;
#else
            return false;
#endif
        }
    };

}
