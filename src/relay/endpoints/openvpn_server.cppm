// OpenVPN Server Endpoint Host interface (UDP & TCP, TLS 1.3 mTLS, tls-crypt-v2, live soft-reset).
export module relay.endpoints.openvpn_server;
import std;
import config.endpoint_types;
import functional;
import openvpn.types;
import corosio;

export namespace relay::endpoints {
    using OpenVpnPacket = std::span<std::uint8_t const>;
    using OpenVpnReply = functional::function_ref<bool(OpenVpnPacket)>;
    struct OpenVpnServerCallbacks {
        // Borrowed reply is synchronous and valid only during the callback.
        functional::move_only_function<bool(std::uint32_t, OpenVpnPacket, OpenVpnReply)> consume;
        functional::move_only_function<void(OpenVpnPacket, OpenVpnReply)> fallback;
        functional::move_only_function<void()> on_peer_routed;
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
    inline constexpr std::size_t openvpn_batch_size = 32;

    // The implementation and its deleter stay in the same distribution
    // module. Only lifecycle operations and a whole TUN batch cross this table.
    struct OpenVpnServerOps {
        void (*submit_tun)(void*, std::span<OpenVpnPacket const>);
        std::expected<std::uint16_t, std::string> (*start)(void*);
        void (*set_admitting)(void*, bool) noexcept;
        void (*stop)(void*) noexcept;
        bool (*running)(void*) noexcept;
        bool (*quiesced)(void*) noexcept;
        OpenVpnServerStats (*stats)(void*);
    };

    struct OpenVpnServer {
        std::shared_ptr<void> state;
        OpenVpnServerOps const* ops = nullptr;

        explicit operator bool() const noexcept { return bool(state); }
        auto start() const { return ops->start(state.get()); }
        auto set_admitting(bool value) const noexcept -> void { ops->set_admitting(state.get(), value); }
        auto stop() const noexcept -> void { ops->stop(state.get()); }
        auto running() const noexcept -> bool { return ops->running(state.get()); }
        auto quiesced() const noexcept -> bool { return ops->quiesced(state.get()); }
        auto stats() const -> OpenVpnServerStats { return ops->stats(state.get()); }
    };

    [[nodiscard]] auto make_openvpn_server(config::OpenVpnServerEndpoint const& cfg, corosio::io_context& context,
                                            OpenVpnServerCallbacks callbacks = {})
        -> std::expected<OpenVpnServer, std::string>;
}
