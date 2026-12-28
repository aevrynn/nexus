export module cli.validate_config;
import std;
import cli.proxy_listener;
import cli.route_files;
import config;

export namespace cli {
    [[nodiscard]] auto validate_native_config(std::string_view input, std::string_view path,
                                               std::string* control_socket = nullptr)
        -> std::expected<void, std::string> {
        auto cfg = config::parse_kdl(input);
        if (!cfg) return std::unexpected(cfg.error());
        if (auto ok=cli::run_detail::validate_client_only_config(*cfg); !ok) return std::unexpected(ok.error());
#ifndef NEXUS_ENABLE_NTP
        if (cfg->ntp) return std::unexpected("NTP is not available in this build");
#endif
        route_config::RuleFileInput rule_input(path,true);
        if (cfg->dns) {
            if (auto loaded=route_config::load_dns_rules(*cfg->dns, rule_input, cfg->state); !loaded) return std::unexpected(loaded.error());
        }
        auto files=route_config::load_route_files(*cfg,rule_input);
        if (!files) return std::unexpected(files.error());
        auto routes=route_config::project_routes(*cfg,std::move(files->ordered));
        for (auto const& in : cfg->inbounds) {
            if (in.type==config::Inbound::masque) continue;
            if (auto snap=cli::compile_route_snapshot(*cfg,routes,in.name); !snap) return std::unexpected(snap.error());
        }
        if (control_socket) *control_socket = std::move(cfg->control_socket);
        return {};
    }
}
