export module relay.http3_datagrams.profile;
import std;
import relay.http3_datagrams.binding;
import quic.http3_client_profile;
import quic.transport_options;
import tls.fingerprint;
import platform.wall_clock;

export namespace relay::http3_datagrams {
    struct ClientProfile {
        Binding binding;
        quic::Http3ClientProfile http;
        using Tls = quic::Http3ClientProfile::Tls;

        [[nodiscard]] auto transport(this ClientProfile const& self) noexcept -> quic::TransportOptions const& {
            return self.http.transport();
        }

        [[nodiscard]] static auto load(
            Binding binding, std::string_view server_name, std::string_view ca_file,
            std::string_view authority, std::uint16_t key_share, bool hybrid_only,
            quic::TransportOptions options, tls::Fingerprint fingerprint,
            std::span<std::array<std::uint8_t, 32> const> pins,
            std::span<std::uint8_t const> remote_public_key_spki,
            std::shared_ptr<platform::WallClock> const& clock = {})
            -> std::expected<std::unique_ptr<ClientProfile>, std::string>;
    };
}
