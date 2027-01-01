// Unified cross-platform system TUN runtime for wireguard, openvpn-client, openconnect, and tailscale.
export module cli.endpoint_system_tun;
import std;
import config;
import platform.network_state;
import relay;

namespace cli::endpoint_tun_detail {
    struct RawSlot;
    struct TsSlot;
}

export namespace cli {
    struct EndpointSystemTunStatus {
        bool healthy = true;
        std::string interface_name;
        std::string detail;
        std::vector<std::string> addresses;
        std::uint64_t revision = 0;
    };

    class EndpointSystemTunRuntime {
        std::vector<std::shared_ptr<endpoint_tun_detail::RawSlot>> raw_slots_;
        std::vector<std::unique_ptr<endpoint_tun_detail::TsSlot>> ts_slots_;
        std::vector<std::pair<bool, std::size_t>> order_;
    public:
        EndpointSystemTunRuntime();
        ~EndpointSystemTunRuntime();
        EndpointSystemTunRuntime(EndpointSystemTunRuntime const&) = delete;
        auto operator=(EndpointSystemTunRuntime const&) -> EndpointSystemTunRuntime& = delete;
        EndpointSystemTunRuntime(EndpointSystemTunRuntime&&) noexcept;
        auto operator=(EndpointSystemTunRuntime&&) noexcept -> EndpointSystemTunRuntime&;

        [[nodiscard]] auto configure_endpoint(config::NamedEndpoint const& ep, config::Config const& cfg,
                                              std::uint64_t config_generation = 0)
            -> std::expected<void, std::string>;
        [[nodiscard]] auto start(std::shared_ptr<relay::Server> endpoint_server)
            -> std::expected<void, std::string>;
        auto request_network_change(std::shared_ptr<platform::network::Snapshot const> const&,
                                    std::shared_ptr<platform::network::Snapshot const> const&) noexcept -> void;
        [[nodiscard]] auto has_endpoints() const noexcept -> bool { return !order_.empty(); }
        [[nodiscard]] auto endpoint_count() const noexcept -> std::size_t { return order_.size(); }
        [[nodiscard]] auto endpoint_healthy(std::size_t index) const noexcept -> bool;
        [[nodiscard]] auto endpoint_status(std::string_view name) const
            -> std::optional<EndpointSystemTunStatus>;
        [[nodiscard]] auto healthy() const noexcept -> bool;
        [[nodiscard]] auto failure() const -> std::optional<std::string>;
        auto begin_drain() noexcept -> void { stop(); }
        [[nodiscard]] auto drained() const noexcept -> bool;
        auto stop() noexcept -> void;
    };
}
