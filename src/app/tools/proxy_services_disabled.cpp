module cli.proxy_services;
import std;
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

#ifndef MCPP_FEATURE_ACME
    auto init_acme_service(config::AcmeServiceConfig const&, logging::Runtime&, AcmeHooks)
        -> std::expected<ServiceHandle, std::string> {
        return std::unexpected("acme service requires the acme build feature");
    }
    auto acme_http01_port(ServiceHandle const&) noexcept -> std::uint16_t { return 0; }
    auto acme_alpn01_port(ServiceHandle const&) noexcept -> std::uint16_t { return 0; }
    auto acme_credential_generation(ServiceHandle const&) noexcept -> std::uint64_t { return 0; }
    auto acme_has_valid_credential(ServiceHandle const&) noexcept -> bool { return false; }
    auto acme_dns01_record(ServiceHandle const&, std::string_view) -> std::optional<std::string> { return std::nullopt; }

    namespace cert_provider_detail {
        auto load_persisted_cert_bundle(std::string_view) -> std::optional<IssuedCertBundle> { return std::nullopt; }
        auto save_persisted_cert_bundle(std::string_view, IssuedCertBundle const&) -> std::expected<void, std::string> {
            return {};
        }
        auto issue_dns01_cert_bundle(
            std::string_view, std::string_view, std::string_view,
            std::vector<std::string> const&, std::int64_t,
            functional::function_ref<bool(std::string_view, std::string_view)>,
            std::stop_token) -> std::expected<IssuedCertBundle, std::string> {
            return std::unexpected("Tailscale ACME certificate issuance requires the acme build feature");
        }
    }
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

#ifndef MCPP_FEATURE_TOR
    auto init_tor_service(config::TorServiceConfig const&, logging::Runtime&, TorHooks)
        -> std::expected<ServiceHandle, std::string> {
        return std::unexpected("tor service requires the tor build feature");
    }
    auto tor_signal_newnym(ServiceHandle&) -> std::expected<void, std::string> {
        return std::unexpected("tor service requires the tor build feature");
    }
    auto tor_query_bootstrap(ServiceHandle&) -> std::expected<int, std::string> {
        return std::unexpected("tor service requires the tor build feature");
    }
#endif

#ifndef MCPP_FEATURE_DERP_SERVER
    auto init_derp_server_service(config::DerpServerServiceConfig const&, logging::Runtime&)
        -> std::expected<ServiceHandle, std::string> {
        return std::unexpected("derp-server requires the derp-server build feature");
    }
    auto derp_bound_port(ServiceHandle const&) noexcept -> std::uint16_t { return 0; }
    auto derp_stun_bound_port(ServiceHandle const&) noexcept -> std::uint16_t { return 0; }
    auto derp_public_key(ServiceHandle const&) noexcept -> std::array<std::uint8_t, 32> { return {}; }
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
