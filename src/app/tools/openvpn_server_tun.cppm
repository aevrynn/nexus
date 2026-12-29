// System TUN device bridge for OpenVpnServerRuntime (zero-sleep 32-packet batching).
export module cli.openvpn_server_tun;
import std;
import config;
import packet.endpoint_tun;
import packet.tun_network_plan;
import platform.ip_address;
import relay.endpoints.openvpn_server;

export namespace cli::openvpn_server_detail {
    [[nodiscard]] auto build_openvpn_server_tun_config(config::OpenVpnServerEndpoint const& ep)
        -> std::expected<packet::EndpointTunConfig, std::string>;

    class OpenVpnServerTunBridge {
        packet::EndpointTunPort tun_;
        std::jthread reader_;
        std::atomic_bool stop_{false};
        std::atomic_bool reader_failed_{false};
        std::atomic_bool open_drained_{true};
        std::mutex write_mu_;

    public:
        OpenVpnServerTunBridge() = default;
        ~OpenVpnServerTunBridge() { close(); }
        OpenVpnServerTunBridge(OpenVpnServerTunBridge const&) = delete;
        auto operator=(OpenVpnServerTunBridge const&) -> OpenVpnServerTunBridge& = delete;

        [[nodiscard]] auto start(config::OpenVpnServerEndpoint const& ep,
                                 relay::endpoints::OpenVpnServer& host)
            -> std::expected<void, std::string>;
        auto write_from_peer(std::span<std::uint8_t const> ip_packet) noexcept -> bool;
        auto stop_reader() noexcept -> void;
        auto close() noexcept -> void;
        [[nodiscard]] auto healthy() const noexcept -> bool;
        [[nodiscard]] auto drained() const noexcept -> bool;
        [[nodiscard]] auto device_name() const noexcept -> std::string_view;
    };
}
