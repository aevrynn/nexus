module cli.proxy_services;
import std;
import capy;
import corosio;
import config;
import logging.cli;

namespace cli {
#ifndef MCPP_FEATURE_MEMORY_BUDGET
    auto init_watchdog_service(config::MemoryWatchdogConfig const&, logging::Runtime&, WatchdogHooks)
        -> std::expected<ServiceHandle, std::string> {
        return std::unexpected("memory-watchdog requires the memory-budget build feature");
    }
#endif

#ifndef MCPP_FEATURE_SNI_DEMUX
    auto init_sni_demux_service(config::SniDemuxConfig const&, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string> {
        return std::unexpected("sni-demux requires the sni-demux build feature");
    }
    auto sni_demux_bound_port(ServiceHandle const&) noexcept -> std::uint16_t { return 0; }
#endif

#ifndef MCPP_FEATURE_REVERSE_TUNNEL
    auto init_reverse_tunnel_service(config::ReverseTunnelServiceConfig const&, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string> {
        return std::unexpected("reverse-tunnel requires the reverse-tunnel build feature");
    }
    auto reverse_tunnel_control_port(ServiceHandle const&) noexcept -> std::uint16_t { return 0; }
    auto reverse_tunnel_expose_port(ServiceHandle const&) noexcept -> std::uint16_t { return 0; }
#endif

#ifndef MCPP_FEATURE_BRIDGE
    auto init_bridge_service(config::BridgeServiceConfig const&, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string> {
        return std::unexpected("bridge requires the bridge build feature");
    }
    auto init_bridge_service_with_fds(config::BridgeServiceConfig const&, int, int, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string> {
        return std::unexpected("bridge requires the bridge build feature");
    }
    auto bridge_stats(ServiceHandle const&) noexcept -> BridgeStatsSnapshot { return {}; }
#endif

#ifndef MCPP_FEATURE_SERVICE_CONTROL
    auto OptionalServicesRuntime::control_service(corosio::io_context&, std::string_view, ServiceCommand) const
        -> capy::task<std::expected<ServiceStatus, std::string>> {
        co_return std::unexpected("service control requires the service-control build feature");
    }
#endif

#ifndef MCPP_FEATURE_SERVICE_LISTENER
    auto svc_detail::PluginServiceState::attach_listener(this PluginServiceState&, corosio::io_context&)
        -> std::expected<void, std::string> {
        return std::unexpected("service listeners are unavailable in this build");
    }
#endif

#ifndef MCPP_FEATURE_TLS
    namespace cert_provider_detail {
        auto make_credential_erased() -> std::shared_ptr<void> { return {}; }

        auto validate_credential_pem(std::string_view, std::string_view)
            -> std::expected<void, std::string> {
            return std::unexpected("TLS certificate-provider requires the tls build feature");
        }

        auto update_credential_pem(std::shared_ptr<void> const&, std::string_view, std::string_view)
            -> std::expected<std::uint64_t, std::string> {
            return std::unexpected("TLS certificate-provider requires the tls build feature");
        }

        auto credential_generation(std::shared_ptr<void> const&) noexcept -> std::uint64_t { return 0; }
    }
#endif
}
