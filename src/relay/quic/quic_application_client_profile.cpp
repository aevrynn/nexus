module;
#include "../../../include/nexus/protocol_quic_profile.h"
module relay.quic_application_client_profile;
import std;
import config;
import relay.quic_application_profile;
import quic.tls_client;
import quic.optional_client_resumption;
import quic.ech_config;
import tls.profiles;
import tls.fingerprint;
import tls.certificate_trust;
import platform.ip_address;
import platform.wall_clock;
import corosio;

namespace relay::quic_app {
    auto ClientProfile::identity() const noexcept -> Bytes {
        auto const& name = tls_.server_name;
        return ip_ ? ip_->view() : Bytes(reinterpret_cast<Byte const*>(name.data()), name.size());
    }

    auto ClientProfile::CertificatePolicy::operator()(std::span<Bytes const> chain) const
        -> std::expected<void, tls::CertificateTrustError> {
        auto kind = profile_.ip_ ? tls::PeerNameKind::ip : tls::PeerNameKind::dns;
        return tls::verify_server_certificate_chain(chain, profile_.tls_.anchors, kind, profile_.identity(),
            platform::WallClock::seconds(profile_.tls_.wall_clock.get()), profile_.tls_.certificate_pins);
    }

    auto ClientProfile::CertificatePolicy::verify_outer_dns(std::span<Bytes const> chain, std::string_view dns_name) const
        -> std::expected<void, tls::CertificateTrustError> {
        auto name = Bytes(reinterpret_cast<Byte const*>(dns_name.data()), dns_name.size());
        return tls::verify_server_certificate_chain(chain, profile_.tls_.anchors, tls::PeerNameKind::dns, name,
            platform::WallClock::seconds(profile_.tls_.wall_clock.get()));
    }

    auto ClientProfile::load(config::QuicAppOutbound const& cfg, std::shared_ptr<platform::WallClock> const& clock)
        -> std::expected<std::unique_ptr<ClientProfile>, std::string> {
        auto binding = Binding::load(cfg);
        if (!binding) return std::unexpected(binding.error());
        auto group = cfg.key_exchange == config::TlsKeyExchange::x25519 ? std::uint16_t{0x001d} : std::uint16_t{0x11ec};
        std::array alpn{(*binding)->alpn()};
        auto profile = tls::ClientProfile::load(cfg.server_name, cfg.ca_file, group,
            cfg.key_exchange == config::TlsKeyExchange::x25519_mlkem768_only, alpn);
        if (!profile) return std::unexpected(profile.error());
        profile->certificate_pins = cfg.certificate_sha256;
        profile->wall_clock = clock;
        return std::unique_ptr<ClientProfile>(new ClientProfile(std::move(*profile), std::move(*binding), cfg.fingerprint));
    }

    auto ClientProfile::tls_client(corosio::endpoint const& peer, quic::EchConfig const* ech) const
        -> std::expected<std::unique_ptr<Tls>, std::string> {
        std::array alpn{binding_->alpn()};
        auto sni = ip_ ? std::optional<std::string_view>{} : std::optional<std::string_view>{tls_.server_name};
        auto config = tls::make_profile_fingerprint_config(
            fingerprint_, tls_.key_share, tls_.hybrid_only, tls::HandshakeTransport::quic);
        auto shaped = tls::make_fingerprint_hello(sni, alpn, config, tls::HandshakeTransport::quic,
                                                   Bytes{}, {}, ech != nullptr);
        if (!shaped) return std::unexpected("cannot create QUIC ClientHello");
#ifdef NEXUS_QUIC_RESUMPTION
        if (!ech && peer.port() && tls_.certificate_pins.empty()) {
            // ResumptionPki borrows the identity for the full connection,
            // including asynchronous certificate and ticket processing.
            auto kind = ip_ ? tls::PeerNameKind::ip : tls::PeerNameKind::dns;
            auto setup = quic::ClientResumptionSetup<Tickets>::create(std::move(shaped->hello),
                shaped->initial_groups(), tls_.anchor_views(), kind, identity(), platform::WallClock::seconds(tls_.wall_clock.get()),
                alpn.front(), tickets_, quic::ticket_peer_scope(peer), binding_->has(NX_QUIC_ZERO_RTT));
            if (!setup) return std::unexpected("cannot initialize QUIC TLS recovery");
            return std::make_unique<Tls>(std::move(*setup));
        }
#else
        (void)peer;
#endif
        auto client = std::make_unique<Tls>(std::move(shaped->hello), shaped->initial_groups(),
                                             CertificatePolicy{*this}, alpn.front());
        if (ech && !client->enable_ech(*ech)) return std::unexpected("cannot initialize QUIC ECH");
        return client;
    }
}
