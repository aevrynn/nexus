// Disabled stub for EndpointSystemTunRuntime when system TUN endpoint features are inactive.
export module cli.endpoint_system_tun;
import std;
import config;
import platform.network_state;
import relay;

export namespace cli {
    struct EndpointSystemTunStatus {
        bool healthy = true;
        std::string interface_name;
        std::string detail;
        std::vector<std::string> addresses;
        std::uint64_t revision = 0;
    };

    class EndpointSystemTunRuntime {
    public:
        EndpointSystemTunRuntime() = default;
        ~EndpointSystemTunRuntime() = default;
        EndpointSystemTunRuntime(EndpointSystemTunRuntime const&) = delete;
        auto operator=(EndpointSystemTunRuntime const&) -> EndpointSystemTunRuntime& = delete;
        EndpointSystemTunRuntime(EndpointSystemTunRuntime&&) noexcept = default;
        auto operator=(EndpointSystemTunRuntime&&) noexcept -> EndpointSystemTunRuntime& = default;

        [[nodiscard]] auto configure_endpoint(config::NamedEndpoint const& ep, config::Config const&,
                                              std::uint64_t = 0) -> std::expected<void, std::string> {
            return std::unexpected("system TUN endpoint '" + ep.name + "' is unavailable in this build");
        }
        [[nodiscard]] auto start(std::shared_ptr<relay::Server>) -> std::expected<void, std::string> {
            return {};
        }
        [[nodiscard]] auto has_endpoints() const noexcept -> bool { return false; }
        auto request_network_change(std::shared_ptr<platform::network::Snapshot const> const&,
                                    std::shared_ptr<platform::network::Snapshot const> const&) noexcept -> void {}
        [[nodiscard]] auto endpoint_count() const noexcept -> std::size_t { return 0; }
        [[nodiscard]] auto endpoint_healthy(std::size_t) const noexcept -> bool { return false; }
        [[nodiscard]] auto endpoint_status(std::string_view) const
            -> std::optional<EndpointSystemTunStatus> {
            return std::nullopt;
        }
        [[nodiscard]] auto healthy() const noexcept -> bool { return true; }
        [[nodiscard]] auto failure() const -> std::optional<std::string> { return std::nullopt; }
        auto begin_drain() noexcept -> void {}
        [[nodiscard]] auto drained() const noexcept -> bool { return true; }
        auto stop() noexcept -> void {}
    };
}
