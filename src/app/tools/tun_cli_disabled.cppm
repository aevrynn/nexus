export module cli.tun_enabled;
import std;
import logging.cli;
import platform.network_state;
import config;
import relay;

export namespace cli::tun_enabled {
    class Runtime {
    public:
        explicit Runtime(logging::Runtime const* = nullptr) noexcept {}
        auto resize(std::size_t) noexcept -> void {}
        auto configure(std::size_t, config::InboundConfig const& entry, config::Config const&, std::uint64_t = 1) -> std::expected<void, std::string> {
            if (entry.tun) return std::unexpected("TUN inbound is unavailable in this build");
            return {};
        }
        auto configure_endpoint(config::NamedEndpoint const& ep, config::Config const&) -> std::expected<void, std::string> {
            if (ep.kind == config::EndpointKind::masque_client && ep.is_system())
                return std::unexpected("MASQUE system TUN endpoint is unavailable in this build");
            return {};
        }
        auto start(std::size_t, relay::Server&) -> std::expected<std::string, std::string> {
            return std::unexpected("TUN inbound is unavailable in this build");
        }
        auto start_endpoints(std::shared_ptr<relay::Server>) -> std::expected<std::vector<std::string>, std::string> { return {}; }
        [[nodiscard]] auto has_endpoints() const noexcept -> bool { return false; }
        [[nodiscard]] auto endpoint_count() const noexcept -> std::size_t { return 0; }
        [[nodiscard]] auto endpoint_healthy(std::size_t) const noexcept -> bool { return false; }
        [[nodiscard]] auto endpoint_device_name(std::size_t) const -> std::string { return {}; }
        auto owns_dns_listener() const noexcept -> bool {return false;}
        auto healthy() const noexcept -> bool { return true; }
        auto request_memory_reclaim(std::uint8_t) noexcept -> void {}
        auto request_network_change(std::shared_ptr<platform::network::Snapshot const> const&,
            std::shared_ptr<platform::network::Snapshot const> const&) noexcept -> void {}
        [[nodiscard]] auto queue_outbound_probe(std::size_t,std::shared_ptr<relay::OutboundProbe>) noexcept -> bool {return false;}
        auto failure() const -> std::optional<std::string> { return {}; }
        auto begin_drain() noexcept -> void {}
        [[nodiscard]] auto drained() const noexcept -> bool { return true; }
        auto stop() noexcept -> void {}
    };

    inline auto cleanup_tun() -> int { return 0; }
    [[nodiscard]] inline auto update_active_tun_route_sets(relay::Server const*, config::TunInbound const&)
        -> std::expected<bool, std::string> { return false; }
}
