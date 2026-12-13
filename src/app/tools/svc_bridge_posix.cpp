module cli.proxy_services;
import std;
import config;
import logging;
import cli.svc_bridge_posix_core;

namespace cli {
    namespace {
        using BridgeState = bridge_detail::PosixBridgeState<bridge_detail::PlainPhysOps>;
    }

    auto init_bridge_service(config::BridgeServiceConfig const&, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string> {
        return std::unexpected("bridge: L3 AF_PACKET/TUN bridging is supported on Linux");
    }

    auto init_bridge_service_with_fds(config::BridgeServiceConfig const& cfg, int tun_fd, int phys_fd, logging::Runtime& logs)
        -> std::expected<ServiceHandle, std::string> {
        return bridge_detail::start_posix_bridge_pump<bridge_detail::PlainPhysOps>(cfg, tun_fd, phys_fd, logs);
    }

    auto bridge_stats(ServiceHandle const& h) noexcept -> BridgeStatsSnapshot {
        if (!h.state) return {};
        return static_cast<BridgeState const*>(h.state.get())->snapshot();
    }
}
