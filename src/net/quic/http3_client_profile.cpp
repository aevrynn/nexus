module quic.http3_client_profile;
import std;
import quic.ech_config;
import quic.optional_client_resumption;
import quic.transport_options;
import platform.ip_address;
import tls.fingerprint;
import tls.profiles;
import tls.certificate_trust;
import corosio;

namespace quic {
    Http3ClientProfile::Http3ClientProfile(tls::ClientProfile tls, std::string authority, TransportOptions options,
        tls::Fingerprint fingerprint, std::shared_ptr<Http3TicketCache> tickets, std::optional<tls::PinnedSpki> pinned)
        : tls_(std::move(tls)), authority_(std::move(authority)), options_(std::move(options)),
          fingerprint_(fingerprint), pinned_spki_(std::move(pinned))
#ifdef NEXUS_QUIC_RESUMPTION
        , tickets_(std::move(tickets))
#endif
    {
#ifdef NEXUS_QUIC_RESUMPTION
        if (tickets_) ip_identity_ = platform::parse_ip_address(tls_.server_name);
#else
        (void)tickets;
#endif
    }

    auto Http3ClientProfile::CertificatePolicy::operator()(std::span<std::span<std::uint8_t const> const> chain) const
        -> std::expected<void, tls::CertificateTrustError> {
        if (profile_.pinned_spki_) return tls::verify_server_certificate_spki(chain, *profile_.pinned_spki_);
        auto now = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        auto const& name = profile_.tls_.server_name;
        auto ip = platform::parse_ip_address(name);
        auto identity = ip ? ip->view() : std::span(reinterpret_cast<std::uint8_t const*>(name.data()), name.size());
        return tls::verify_server_certificate_chain(
            chain, profile_.tls_.anchor_views(), ip ? tls::PeerNameKind::ip : tls::PeerNameKind::dns,
            identity, now, profile_.tls_.certificate_pins);
    }

    auto Http3ClientProfile::CertificatePolicy::verify_outer_dns(
        std::span<std::span<std::uint8_t const> const> chain, std::string_view dns_name) const
        -> std::expected<void, tls::CertificateTrustError> {
        if (profile_.pinned_spki_) return std::unexpected(tls::CertificateTrustError::verification_failed);
        auto now = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        auto identity = std::span(reinterpret_cast<std::uint8_t const*>(dns_name.data()), dns_name.size());
        return tls::verify_server_certificate_chain(
            chain, profile_.tls_.anchor_views(), tls::PeerNameKind::dns, identity, now);
    }

    auto Http3ClientProfile::create(tls::ClientProfile const& tls, std::string_view authority, TransportOptions options,
        tls::Fingerprint fingerprint, std::shared_ptr<Http3TicketCache> tickets, std::optional<tls::PinnedSpki> pinned) -> Http3ClientProfile {
        return Http3ClientProfile(tls, std::string(authority), std::move(options), fingerprint, std::move(tickets), std::move(pinned));
    }

    auto Http3ClientProfile::tls_client(corosio::endpoint const& peer, EchConfig const* ech) const
        -> std::expected<std::unique_ptr<Tls>, std::string> {
        if (pinned_spki_ && ech) return std::unexpected("pinned public key cannot be combined with ECH");
        constexpr std::array<std::string_view, 1> alpn{"h3"};
        auto sni = platform::parse_ip_address(tls_.server_name)
            ? std::optional<std::string_view>{} : std::optional<std::string_view>{tls_.server_name};
        auto config = tls::make_profile_fingerprint_config(
            fingerprint_, tls_.key_share, tls_.hybrid_only, tls::HandshakeTransport::quic);
        auto shaped = tls::make_fingerprint_hello(
            sni, alpn, config, tls::HandshakeTransport::quic, std::span<std::uint8_t const>{},
            pinned_spki_ ? std::optional(pinned_spki_->required_signature_scheme()) : std::nullopt, ech != nullptr);
        if (!shaped) return std::unexpected("cannot create HTTP/3 ClientHello");
#ifdef NEXUS_QUIC_RESUMPTION
        if (tickets_ && !ech && tls_.certificate_pins.empty() && !pinned_spki_) {
            auto const& name = tls_.server_name;
            auto identity = ip_identity_ ? ip_identity_->view() :
                std::span(reinterpret_cast<std::uint8_t const*>(name.data()), name.size());
            auto now = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            auto setup = ClientResumptionSetup<Http3TicketCache>::create(std::move(shaped->hello),
                shaped->initial_groups(), tls_.anchor_views(),
                ip_identity_ ? tls::PeerNameKind::ip : tls::PeerNameKind::dns,
                identity, now, "h3", *tickets_, ticket_peer_scope(peer));
            if (!setup) return std::unexpected("cannot initialize HTTP/3 ticket recovery");
            return std::make_unique<Tls>(std::move(*setup));
        }
#else
        (void)peer;
#endif
        auto client = std::make_unique<Tls>(
            std::move(shaped->hello), shaped->initial_groups(), CertificatePolicy{*this}, "h3");
        if (ech && !client->enable_ech(*ech)) return std::unexpected("cannot initialize HTTP/3 ECH");
        return client;
    }
}
