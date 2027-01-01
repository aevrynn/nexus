// System TUN device bridge for IpListenerRuntime (zero-sleep 32-packet batching).
export module cli.ip_listener_tun;
import std;
import config;
import packet.endpoint_tun;
import packet.tun_network_plan;
import platform.ip_address;
import relay.endpoints.ip_listener;

export namespace cli::ip_listener_detail {
    [[nodiscard]] auto build_ip_listener_tun_config(config::IpListenerEndpoint const& ep,
                                                          relay::endpoints::IpListener const& host)
        -> std::expected<packet::EndpointTunConfig, std::string>;

    class IpListenerTunBridge {
        packet::EndpointTunPort tun_;
        std::jthread reader_;
        std::atomic_bool stop_{false};
        std::atomic_bool reader_failed_{false};
        std::atomic_bool open_drained_{true};
        std::mutex write_mu_;

    public:
        IpListenerTunBridge() = default;
        ~IpListenerTunBridge() { close(); }
        IpListenerTunBridge(IpListenerTunBridge const&) = delete;
        auto operator=(IpListenerTunBridge const&) -> IpListenerTunBridge& = delete;

        [[nodiscard]] auto start(config::IpListenerEndpoint const& ep,
                                 relay::endpoints::IpListener& host)
            -> std::expected<void, std::string>;
        auto write_from_peer(std::span<std::uint8_t const> ip_packet) noexcept -> bool;
        auto stop_reader() noexcept -> void;
        auto close() noexcept -> void;
        [[nodiscard]] auto healthy() const noexcept -> bool;
        [[nodiscard]] auto drained() const noexcept -> bool;
        [[nodiscard]] auto device_name() const noexcept -> std::string_view;
    };
}
