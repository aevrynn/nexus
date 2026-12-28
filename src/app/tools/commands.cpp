module cli.commands;
import std;
import policy.route_files;

namespace cli {
    auto version_options(int argc, char** argv, std::string_view program) -> std::expected<bool, int> {
        bool json = false;
        for (int i = 1; i < argc; ++i) {
            std::string_view arg(argv[i]);
            if (arg == "--json") json = true;
            else if (arg == "--help") {
                std::cout << "usage: " << program << " version [--json]\n       "
                          << program << " --version | -V [--json]\n";
                return std::unexpected(0);
            } else {
                std::cerr << "version: unknown option: " << arg << '\n';
                return std::unexpected(2);
            }
        }
        return json;
    }

    auto run_commands(int argc, char** argv, std::string_view program,
                      Commands primary, Commands extra) -> int {
        while (argc >= 2 && (std::string_view(argv[1]) == "-D" || std::string_view(argv[1]) == "--directory")) {
            if (argc < 3) { std::cerr << "-D/--directory requires a directory path\n"; return 2; }
            std::error_code ec;
            auto dir = std::filesystem::canonical(argv[2], ec);
            if (ec || !std::filesystem::is_directory(dir, ec)) {
                std::cerr << "working directory is not accessible: " << argv[2] << '\n';
                return 2;
            }
            route_config::set_working_directory(std::move(dir));
            argc -= 2;
            argv += 2;
        }
        auto help = [&](std::ostream& out) {
            out << "usage: " << program << " [-D <dir>] <command> [arguments]\n"
                << "       " << program << " --version | -V | version [--json]\ncommands:\n";
            list_commands(out, primary);
            list_commands(out, extra);
            out << "Use " << program << " <command> --help for details.\n";
        };
        if (argc < 2 || (argc == 2 && std::string_view(argv[1]) == "--help")) {
            help(argc < 2 ? std::cerr : std::cout);
            return argc < 2 ? 2 : 0;
        }
        std::string_view name(argv[1]);
        if (name == "--version" || name == "-V") name = "version";
        auto selected = find_command(primary, name);
        if (!selected) selected = find_command(extra, name);
        if (!selected) {
            std::cerr << "unknown command: " << name << '\n';
            help(std::cerr);
            return 2;
        }
        return selected->run(argc - 1, argv + 1);
    }
}
