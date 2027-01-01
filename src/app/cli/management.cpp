import std;
import cli.commands;
import cli.control;
import cli.gen_tools;

auto nexus_rule_explain(int argc, char** argv) -> int;
auto nexus_rule_convert(int argc, char** argv) -> int;
auto nexus_rule_merge(int argc, char** argv) -> int;
auto nexus_rule_fetch(int argc, char** argv) -> int;
auto nexus_state(int argc, char** argv) -> int;
auto nexus_rule_watch(int argc, char** argv) -> int;
auto nexus_convert_config(int argc, char** argv) -> int;
auto nexus_workspace(int argc, char** argv) -> int;
auto nexus_provider(int argc, char** argv) -> int;
auto nexus_system_proxy(int argc, char** argv) -> int;
auto nexus_service(int argc, char** argv) -> int;
auto nexus_dashboard(int argc, char** argv) -> int;
#ifdef MCPP_FEATURE_ACME
auto nexus_acme(int argc, char** argv) -> int;
#endif

namespace {
    auto rule(int argc, char** argv) -> int {
        static constexpr cli::Command commands[] = {
            {"convert", nexus_rule_convert},
            {"merge", nexus_rule_merge},
            {"explain", nexus_rule_explain},
            {"fetch", nexus_rule_fetch},
            {"watch", nexus_rule_watch},
        };
        if (argc == 1 || (argc == 2 && std::string_view(argv[1]) == "--help")) {
            auto& out = argc == 1 ? std::cerr : std::cout;
            out << "usage: " << cli::management_binary << " rule <command> [arguments]\ncommands:\n";
            cli::list_commands(out, commands);
            return argc == 1 ? 2 : 0;
        }
        auto selected = cli::find_command(commands, argv[1]);
        if (!selected) { std::cerr << "unknown rule command: " << argv[1] << '\n'; return 2; }
        return selected->run(argc - 1, argv + 1);
    }
}

auto nexus_management_commands() -> cli::Commands {
    static constexpr cli::Command commands[] = {
        {"rule", rule},
        {"control", cli::run_control},
        {"state", nexus_state},
        {"generate", cli::nexus_generate},
        {"tools", cli::nexus_tools},
        {"convert-config", nexus_convert_config},
        {"workspace", nexus_workspace},
        {"provider", nexus_provider},
        {"system-proxy", nexus_system_proxy},
        {"service", nexus_service},
        {"dashboard", nexus_dashboard},
#ifdef MCPP_FEATURE_ACME
        {"acme", nexus_acme},
#endif
    };
    return commands;
}
