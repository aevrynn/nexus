import std;
import cli.proxy_listener;
import cli.proxy_providers;
import cli.route_files;
import config;

auto nexus_check(int argc,char** argv) -> int {
    constexpr std::string_view check_usage="usage: nexus check [--config|-c <config.kdl> | --config-dir|-C <dir>] [--host-override <file>] [--print-merged]\n";
    if (argc==2 && std::string_view(argv[1])=="--help") { std::cout << check_usage; return 0; }
    std::string path, host_override;
    bool is_dir=false, print_merged=false, has_host_override=false;
    for (int i=1; i<argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg=="--print-merged") { print_merged=true; continue; }
        if (arg=="--config" || arg=="-c" || arg=="--config-dir" || arg=="-C") {
            if (!path.empty() || i+1>=argc || std::string_view(argv[i+1]).empty()) { std::cerr << check_usage; return 2; }
            is_dir=(arg=="--config-dir" || arg=="-C");
            path=argv[++i];
            continue;
        }
        if (arg=="--host-override") {
            if (has_host_override || i+1>=argc || std::string_view(argv[i+1]).empty()) { std::cerr << check_usage; return 2; }
            has_host_override=true;
            host_override=argv[++i];
            continue;
        }
        if (arg.starts_with('-') || !path.empty()) { std::cerr << check_usage; return 2; }
        path=std::string(arg);
    }
    if (path.empty()) { std::cerr << check_usage; return 2; }
    auto fail=[](std::string_view err) { std::cerr << "check: " << err << '\n'; return 1; };
    auto data=cli::read_config_source(path,is_dir,host_override);
    if (!data) return fail(data.error());
    cli::ProxyProviderManager providers;
    auto expanded=providers.prepare_readonly(*data,path,true);
    if (!expanded) return fail(expanded.error());
    auto cfg=config::parse_kdl(expanded->expanded_kdl);
    if (!cfg) return fail(cfg.error());
    if (auto ok=cli::run_detail::validate_client_only_config(*cfg); !ok) return fail(ok.error());
#ifndef NEXUS_ENABLE_NTP
    if (cfg->ntp) return fail("NTP is not available in this build");
#endif
    route_config::RuleFileInput rule_input(path,true);
    if (cfg->dns) {
        if (auto loaded=route_config::load_dns_rules(*cfg->dns, rule_input, cfg->state); !loaded) return fail(loaded.error());
    }
    auto files=route_config::load_route_files(*cfg,rule_input);
    if (!files) return fail(files.error());
    auto routes=route_config::project_routes(*cfg,std::move(files->ordered));
    for (auto const& in : cfg->inbounds) {
        if (in.type==config::Inbound::masque) continue;
        if (auto snap=cli::compile_route_snapshot(*cfg,routes,in.name); !snap) return fail(snap.error());
    }
    if (print_merged) {
        if (auto ok=expanded->persist_secrets(); !ok) return fail(ok.error());
        std::cout << expanded->expanded_kdl;
        if (!expanded->expanded_kdl.empty() && expanded->expanded_kdl.back()!='\n') std::cout << '\n';
    } else {
        std::cout << "configuration valid\n";
    }
    return 0;
}
