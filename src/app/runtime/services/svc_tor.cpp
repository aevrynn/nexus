module cli.proxy_services;
import std;
import config;
import logging;
import logging.cli;
import relay.plugin;
import cli.tor_config;

namespace cli {
    auto init_tor_service(config::TorServiceConfig const& cfg, logging::Runtime& logs)
        -> std::expected<ServiceHandle, std::string> {
        auto profile = cli::tor::prepare_control(cfg);
        if (!profile) return std::unexpected(std::move(profile.error()));
        auto handle = svc_detail::start_plugin_service(std::move(*profile), logs, "tor");
        if (!handle) return handle;
        logs.emit(logging::Level::info, logging::Domain::core, 101, {},
            "tor service wired (socks {}:{}, control {}:{}, isolate={})",
            cfg.socks_host, cfg.socks_port, cfg.control_host, cfg.control_port, cfg.isolate_streams);
        return handle;
    }
}
