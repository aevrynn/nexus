// OpenVPN Server Endpoint Host interface (UDP & TCP, TLS 1.3 mTLS, tls-crypt-v2, live soft-reset).
export module relay.endpoints.openvpn_server;
import std;
import config.endpoint_types;
import functional;
import openvpn.types;
import corosio;

export namespace relay::endpoints {
    struct OpenVpnServerCallbacks {
        functional::move_only_function<void(std::uint32_t peer_id, std::span<std::uint8_t const> ip_packet)> on_client_ip;
        functional::move_only_function<void(std::uint32_t peer_id, std::string_view username, std::optional<std::string_view> cert_cn)> on_client_connected;
        functional::move_only_function<void(std::uint32_t peer_id)> on_client_disconnected;
        bool issue_auth_token = true;
        bool start_paused = false;
    };

    struct OpenVpnServerStats {
        std::size_t active_clients = 0;
        std::uint64_t handshakes_completed = 0;
        std::uint64_t rekeys_completed = 0;
        std::uint64_t auth_token_rekeys = 0;
        std::uint64_t mtls_verified_clients = 0;
        std::uint64_t exit_notifies_received = 0;
        std::uint64_t data_rx_packets = 0;
        std::uint64_t data_tx_packets = 0;
        std::optional<openvpn::Cipher> last_negotiated_cipher;
        std::uint8_t last_active_key_id = 0;
    };

    // The host owns the interface and reload lifecycle. The implementation
    // owns all protocol state, including pending handshakes and peer leases.
    struct OpenVpnServer {
        virtual ~OpenVpnServer() = default;
        virtual auto start() -> std::expected<std::uint16_t, std::string> = 0;
        virtual auto send_ip_to_peer(std::uint32_t, std::span<std::uint8_t const>) -> bool = 0;
        virtual auto send_ip_packet(std::span<std::uint8_t const>) -> bool = 0;
        virtual auto trigger_rekey(std::uint32_t) -> bool = 0;
        virtual auto set_admitting(bool) noexcept -> void = 0;
        virtual auto stop() noexcept -> void = 0;
        virtual auto running() const noexcept -> bool = 0;
        virtual auto quiesced() const noexcept -> bool = 0;
        virtual auto bound_port() const noexcept -> std::uint16_t = 0;
        virtual auto stats() const -> OpenVpnServerStats = 0;
    };

    [[nodiscard]] auto make_openvpn_server(config::OpenVpnServerEndpoint const& cfg, corosio::io_context& context,
                                            OpenVpnServerCallbacks callbacks = {})
        -> std::expected<std::shared_ptr<OpenVpnServer>, std::string>;
}
