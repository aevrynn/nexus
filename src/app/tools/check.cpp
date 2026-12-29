import std;
import cli.commands;
import cli.validate_config;
import cli.route_files;

auto nexus_check(int argc,char** argv) -> int {
    constexpr cli::Usage check_usage{
        "usage: {} check [--config|-c <config.kdl> | --config-dir|-C <dir>] [--host-override <file>] [--print-merged]\n",
        cli::runtime_binary};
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
    if (auto ok = cli::validate_native_config(*data, path, nullptr, true); !ok) return fail(ok.error());
    if (print_merged) {
        std::cout << *data;
        if (!data->empty() && data->back() != '\n') std::cout << '\n';
    } else {
        std::cout << "configuration valid\n";
    }
    return 0;
}
