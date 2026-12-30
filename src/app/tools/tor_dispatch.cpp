module cli.proxy_services;
import std;
import config;
import logging.cli;
import relay.module_loader;

#ifdef NEXUS_ENABLE_TOR
namespace cli {
    auto init_tor_service(config::TorServiceConfig const& cfg, logging::Runtime& logs, TorHooks hooks)
        -> std::expected<ServiceHandle, std::string> {
        static auto const fn = relay::module_entry<decltype(init_tor_service), "tor">("nx_tor_service");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(cfg, logs, std::move(hooks));
    }
    auto tor_signal_newnym(ServiceHandle& handle) -> std::expected<void, std::string> {
        static auto const fn = relay::module_entry<decltype(tor_signal_newnym), "tor">("nx_tor_signal");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(handle);
    }
    auto tor_query_bootstrap(ServiceHandle& handle) -> std::expected<int, std::string> {
        static auto const fn = relay::module_entry<decltype(tor_query_bootstrap), "tor">("nx_tor_bootstrap");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(handle);
    }
}
#endif

#ifdef MCPP_FEATURE_DERP_SERVER
namespace cli {
    auto init_derp_server_service(config::DerpServerServiceConfig const& cfg, logging::Runtime& logs)
        -> std::expected<ServiceHandle, std::string> {
        static auto const fn = relay::module_entry<decltype(init_derp_server_service), "derp">("nx_derp");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(cfg, logs);
    }
    auto derp_bound_port(ServiceHandle const& h) noexcept -> std::uint16_t {
        static auto const fn = relay::module_entry<decltype(derp_bound_port), "derp">("nx_derp_port");
        return fn ? (*fn)(h) : 0;
    }
    auto derp_stun_bound_port(ServiceHandle const& h) noexcept -> std::uint16_t {
        static auto const fn = relay::module_entry<decltype(derp_stun_bound_port), "derp">("nx_derp_stun");
        return fn ? (*fn)(h) : 0;
    }
    auto derp_public_key(ServiceHandle const& h) noexcept -> std::array<std::uint8_t, 32> {
        static auto const fn = relay::module_entry<decltype(derp_public_key), "derp">("nx_derp_key");
        return fn ? (*fn)(h) : std::array<std::uint8_t, 32>{};
    }
}
#endif
