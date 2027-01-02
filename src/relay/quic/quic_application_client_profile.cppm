export module relay.quic_application_client_profile;
import std;
import platform.wall_clock;
import config;
import relay.quic_application_profile;
import quic.transport_options;
import quic.tls_client;
import quic.optional_client_resumption;
import quic.ech_config;
import tls.profiles;
import tls.fingerprint;
import tls.certificate_trust;
import platform.ip_address;
import corosio;

export namespace relay::quic_app {
    class ClientProfile {
        tls::ClientProfile tls_;
        std::unique_ptr<Binding> binding_;
        std::optional<platform::IpAddress> ip_;
        [[nodiscard]] auto identity() const noexcept -> Bytes;
        tls::Fingerprint fingerprint_ = tls::Fingerprint::native;

#ifdef NEXUS_QUIC_RESUMPTION
        using Tickets=quic::SharedResumptionCache<tls::ResumptionCache<8,quic::TransportTicket>>;
        mutable Tickets tickets_;
#endif

        ClientProfile(tls::ClientProfile tls, std::unique_ptr<Binding> binding, tls::Fingerprint fp)
            : tls_(std::move(tls)), binding_(std::move(binding)), ip_(platform::parse_ip_address(tls_.server_name)), fingerprint_(fp) {}

    public:
        ~ClientProfile() = default;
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
        using Tls=quic::SelectableTlsClient<CertificatePolicy,Tickets>;
#else
        using Tls=quic::TlsClient<CertificatePolicy>;
#endif

        static auto load(config::QuicAppOutbound const&, std::shared_ptr<platform::WallClock> const& clock = {})
            -> std::expected<std::unique_ptr<ClientProfile>, std::string>;
        [[nodiscard]] auto tls_client(corosio::endpoint const&, quic::EchConfig const*) const
            -> std::expected<std::unique_ptr<Tls>, std::string>;
        auto binding(this ClientProfile const& self) noexcept -> Binding const& { return *self.binding_; }
        auto transport(this ClientProfile const& self) noexcept -> quic::TransportOptions const& { return self.binding_->transport; }
    };
}
