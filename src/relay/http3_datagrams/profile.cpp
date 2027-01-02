module relay.http3_datagrams.profile;
import std;
import platform.wall_clock;
import relay.http3_datagrams.binding;
import quic.http3_client_profile;
import quic.transport_options;
import platform.ip_address;
import tls.fingerprint;
import tls.profiles;
import tls.certificate_trust;

namespace relay::http3_datagrams {
    auto ClientProfile::load(
        Binding binding,
        std::string_view server_name,
        std::string_view ca_file,
        std::string_view authority,
        std::uint16_t key_share,
        bool hybrid_only,
        quic::TransportOptions options,
        tls::Fingerprint fingerprint,
        std::span<std::array<std::uint8_t,32> const> pins,
        std::span<std::uint8_t const> remote_public_key_spki, std::shared_ptr<platform::WallClock> const& clock)
        -> std::expected<std::unique_ptr<ClientProfile>, std::string> {
        options.enable_datagrams = true;
        if (binding.settings.max_payload) options.max_udp_payload_size = binding.settings.max_payload;
        if (!options.valid() || authority.empty() || authority.size() > 255 ||
            static_cast<std::uint8_t>(fingerprint) > static_cast<std::uint8_t>(tls::Fingerprint::random))
            return std::unexpected("invalid HTTP/3 client options");
        constexpr std::array<std::string_view, 1> alpn{"h3"};
        tls::ClientProfile tls_profile;
        std::optional<tls::PinnedSpki> spki_pin;
        if (!remote_public_key_spki.empty()) {
            if (!ca_file.empty())
                return std::unexpected("HTTP/3 remote-public-key cannot be combined with ca-file");
            if (!pins.empty())
                return std::unexpected("HTTP/3 remote-public-key cannot be combined with certificate-sha256");
            auto pinned = tls::PinnedSpki::from_der(remote_public_key_spki);
            if (!pinned)
                return std::unexpected("invalid HTTP/3 remote-public-key");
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
                return std::unexpected("invalid HTTP/3 TLS configuration");
            tls_profile = tls::ClientProfile{std::string(server_name), {}, key_share, hybrid_only, {"h3"}};
            spki_pin = std::move(*pinned);
        } else {
            auto tls = tls::ClientProfile::load(server_name, ca_file, key_share, hybrid_only, alpn);
            if (!tls) return std::unexpected(tls.error());
            tls->certificate_pins.assign(pins.begin(), pins.end());
            tls_profile = std::move(*tls);
        }
        std::shared_ptr<quic::Http3TicketCache> tickets;
        tls_profile.wall_clock = clock;
        if constexpr (quic::http3_ticket_recovery)
            if (pins.empty() && !spki_pin) tickets = std::make_shared<quic::Http3TicketCache>();
        auto profile = quic::Http3ClientProfile::create(tls_profile, authority, std::move(options), fingerprint,
                                                        std::move(tickets), std::move(spki_pin));
        return std::make_unique<ClientProfile>(std::move(binding), std::move(profile));
    }
}
