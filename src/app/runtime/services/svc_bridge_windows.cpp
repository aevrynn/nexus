module cli.proxy_services;
import std;
import config;
import logging;
import logging.cli;

namespace cli {
    auto init_bridge_service(config::BridgeServiceConfig const&, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string> {
        return std::unexpected("bridge: L3 AF_PACKET/TUN bridging is supported on Linux");
    }

    auto init_bridge_service_with_fds(config::BridgeServiceConfig const&, int, int, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string> {
        return std::unexpected("bridge: FD pump is not supported on Windows");
    }

    auto bridge_stats(ServiceHandle const&) noexcept -> BridgeStatsSnapshot {
        return {};
    }
}
