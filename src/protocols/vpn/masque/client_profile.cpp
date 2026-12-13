module masque.client_profile;
import std;
import crypto;
import rulefile;
import quic.ech_config;
import quic.optional_client_resumption;
import platform.ip_address;
import tls.fingerprint;
import tls.profiles;
import tls.certificate_trust;
import corosio;

namespace masque {
    ClientProfile::ClientProfile(tls::ClientProfile tls,std::string authority,std::string bearer_header,
        quic::TransportOptions options,tls::Fingerprint fingerprint,std::shared_ptr<HttpTicketCache> tickets,
        std::optional<tls::PinnedSpki> remote_public_key_spki)
        :tls_(std::move(tls)),authority_(std::move(authority)),bearer_header_(std::move(bearer_header)),
         options_(std::move(options)),fingerprint_(fingerprint),remote_public_key_spki_(std::move(remote_public_key_spki))
#ifdef NEXUS_QUIC_RESUMPTION
        ,tickets_(std::move(tickets))
#endif
    {
#ifdef NEXUS_QUIC_RESUMPTION
        if (tickets_) {
            ip_identity_=platform::parse_ip_address(tls_.server_name);
        }
#else
        (void)tickets;
#endif
    }

    ClientProfile::~ClientProfile() {
        crypto::cleanse(std::span(reinterpret_cast<std::uint8_t*>(bearer_header_.data()), bearer_header_.size()));
    }

    auto ClientProfile::CertificatePolicy::operator()(std::span<std::span<std::uint8_t const> const> chain) const
        -> std::expected<void, tls::CertificateTrustError> {
        if (profile_.remote_public_key_spki_)
            return tls::verify_server_certificate_spki(chain, *profile_.remote_public_key_spki_);
        auto now = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        auto const& name = profile_.tls_.server_name;
        auto ip = platform::parse_ip_address(name);
        auto identity = ip ? ip->view() : std::span(reinterpret_cast<std::uint8_t const*>(name.data()), name.size());
        return tls::verify_server_certificate_chain(
            chain, profile_.tls_.anchor_views(), ip ? tls::PeerNameKind::ip : tls::PeerNameKind::dns, identity, now, profile_.tls_.certificate_pins);
    }

    auto ClientProfile::CertificatePolicy::verify_outer_dns(std::span<std::span<std::uint8_t const> const> chain, std::string_view dns_name) const
        -> std::expected<void, tls::CertificateTrustError> {
        if (profile_.remote_public_key_spki_)
            return std::unexpected(tls::CertificateTrustError::verification_failed);
        auto now = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        auto identity = std::span(reinterpret_cast<std::uint8_t const*>(dns_name.data()), dns_name.size());
        return tls::verify_server_certificate_chain(chain, profile_.tls_.anchor_views(), tls::PeerNameKind::dns, identity, now);
    }

    auto ClientProfile::load(
        std::string_view server_name,
        std::string_view ca_file,
        std::string_view authority,
        std::string_view bearer_file,
        std::uint16_t key_share,
        bool hybrid_only,
        quic::TransportOptions options,
        tls::Fingerprint fingerprint,
        std::span<std::array<std::uint8_t,32> const> pins,
        std::span<std::uint8_t const> remote_public_key_spki) -> std::expected<std::unique_ptr<ClientProfile>, std::string> {
        options.enable_datagrams = true;
        if (!options.valid() || authority.empty() || authority.size() > 255 ||
            static_cast<std::uint8_t>(fingerprint) > static_cast<std::uint8_t>(tls::Fingerprint::random))
            return std::unexpected("invalid MASQUE client options");
        constexpr std::array<std::string_view, 1> alpn{"h3"};
        tls::ClientProfile tls_profile;
        std::optional<tls::PinnedSpki> spki_pin;
        if (!remote_public_key_spki.empty()) {
            if (!ca_file.empty())
                return std::unexpected("MASQUE remote-public-key cannot be combined with ca-file");
            if (!pins.empty())
                return std::unexpected("MASQUE remote-public-key cannot be combined with certificate-sha256");
            auto pinned = tls::PinnedSpki::from_der(remote_public_key_spki);
            if (!pinned)
                return std::unexpected("invalid MASQUE remote-public-key");
            if (server_name.empty())
                return std::unexpected("invalid TLS server name");
            if ((key_share != 0x001d && key_share != 0x11ec && key_share != 23 && key_share != 24 && key_share != 25) ||
                (hybrid_only && key_share != 0x11ec))
                return std::unexpected("invalid TLS key exchange");
            auto sni = platform::parse_ip_address(server_name)
                ? std::optional<std::string_view>{} : std::optional<std::string_view>{server_name};
            auto fp_config = tls::make_profile_fingerprint_config(
                fingerprint, key_share, hybrid_only, tls::HandshakeTransport::quic);
            if (!tls::validate_fingerprint_config(
                    sni, alpn, fp_config, tls::HandshakeTransport::quic, std::span<std::uint8_t const>{},
                    pinned->required_signature_scheme()))
                return std::unexpected("invalid MASQUE TLS configuration");
            tls_profile = tls::ClientProfile{std::string(server_name), {}, key_share, hybrid_only, {"h3"}};
            spki_pin = std::move(*pinned);
        } else {
            auto tls = tls::ClientProfile::load(server_name, ca_file, key_share, hybrid_only, alpn);
            if (!tls) return std::unexpected(tls.error());
            tls->certificate_pins.assign(pins.begin(), pins.end());
            tls_profile = std::move(*tls);
        }
        std::shared_ptr<HttpTicketCache> tickets;
        if constexpr (http_ticket_recovery)
            if (pins.empty() && !spki_pin) tickets = std::make_shared<HttpTicketCache>();
        auto token = rulefile::read_password_file(bearer_file);
        if (!token || token->empty()) return std::unexpected("invalid MASQUE bearer-file");
        auto auth_header = "Bearer " + *token;
        crypto::cleanse(std::span(reinterpret_cast<std::uint8_t*>(token->data()), token->size()));
        return std::unique_ptr<ClientProfile>(new ClientProfile(
            std::move(tls_profile), std::string(authority), std::move(auth_header), std::move(options), fingerprint,
            std::move(tickets), std::move(spki_pin)));
    }

    auto ClientProfile::tls_client(corosio::endpoint const& peer,quic::EchConfig const* ech) const
        -> std::expected<std::unique_ptr<ClientProfile::Tls>,std::string> {
        if (remote_public_key_spki_ && ech != nullptr)
            return std::unexpected("MASQUE remote-public-key cannot be combined with ECH");
        constexpr std::array<std::string_view, 1> alpn{"h3"};
        auto sni = platform::parse_ip_address(tls_.server_name)
            ? std::optional<std::string_view>{} : std::optional<std::string_view>{tls_.server_name};
        auto config = tls::make_profile_fingerprint_config(
            fingerprint_, tls_.key_share, tls_.hybrid_only, tls::HandshakeTransport::quic);
        std::optional<std::uint16_t> req_sig = remote_public_key_spki_
            ? std::optional<std::uint16_t>{remote_public_key_spki_->required_signature_scheme()} : std::nullopt;
        auto shaped = tls::make_fingerprint_hello(
            sni, alpn, config, tls::HandshakeTransport::quic, std::span<std::uint8_t const>{},
            req_sig, ech != nullptr);
        if (!shaped) return std::unexpected("cannot create MASQUE ClientHello");
#ifdef NEXUS_QUIC_RESUMPTION
        if (tickets_ && !ech && tls_.certificate_pins.empty() && !remote_public_key_spki_) {
            auto const& name=tls_.server_name;
            auto identity=ip_identity_ ? ip_identity_->view() :
                std::span(reinterpret_cast<std::uint8_t const*>(name.data()),name.size());
            auto now=std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            auto setup=quic::ClientResumptionSetup<HttpTicketCache>::create(std::move(shaped->hello),
                shaped->initial_groups(),tls_.anchor_views(),ip_identity_ ? tls::PeerNameKind::ip : tls::PeerNameKind::dns,
                identity,now,"h3",*tickets_,quic::ticket_peer_scope(peer));
            if (!setup) return std::unexpected("cannot initialize HTTP/3 ticket recovery");
            return std::make_unique<Tls>(std::move(*setup));
        }
#else
        (void)peer;
#endif
        auto client=std::make_unique<Tls>(std::move(shaped->hello),shaped->initial_groups(),CertificatePolicy{*this},"h3");
        if (ech && !client->enable_ech(*ech)) return std::unexpected("cannot initialize MASQUE ECH");
        return client;
    }

}
