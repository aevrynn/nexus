import std;
import corosio;
import cli.commands;
import cli.route_files;
import cli.tun_enabled;
import cli.host_platform;
import encoding.json;

auto nexus_run(int argc, char** argv) -> int;
auto nexus_check(int argc, char** argv) -> int;
#ifdef NEXUS_RUNTIME_ONLY
static constexpr auto nexus_management_commands() -> cli::Commands { return {}; }
#else
auto nexus_management_commands() -> cli::Commands;
#endif

namespace {
    auto print_version(int argc, char** argv) -> int;
    constexpr cli::Command runtime_commands[] = {
        {"run", nexus_run},
        {"check", nexus_check},
        {"version", print_version},
    };

    auto help(std::ostream& out) -> void {
        out << "usage: nexus [-D <dir>] <command> [arguments]\n"
            << "       nexus --version | -V | version [--json]\ncommands:\n";
        cli::list_commands(out, runtime_commands);
        cli::list_commands(out, nexus_management_commands());
        out << "Use nexus <command> --help for details.\n";
    }

    auto print_version(int argc, char** argv) -> int {
        bool as_json = false;
        for (int i = 1; i < argc; ++i) {
            std::string_view arg(argv[i]);
            if (arg == "--json") as_json = true;
            else if (arg == "--help") {
                std::cout << "usage: nexus version [--json]\n       nexus --version | -V [--json]\n";
                return 0;
            } else {
                std::cerr << "version: unknown option: " << arg << '\n';
                return 2;
            }
        }
        constexpr std::string_view kVersion = "0.1.0";
        auto const kOs = cli::host_os_label();
#if defined(__x86_64__) || defined(_M_X64)
        constexpr std::string_view kArch = "x86_64";
#elif defined(__aarch64__) || defined(_M_ARM64)
        constexpr std::string_view kArch = "aarch64";
#elif defined(__riscv) && (__riscv_xlen == 64)
        constexpr std::string_view kArch = "riscv64";
#elif defined(__arm__) || defined(_M_ARM)
        constexpr std::string_view kArch = "arm";
#else
        constexpr std::string_view kArch = "unknown";
#endif
        auto const backend = corosio::runtime_backend_name();
#if defined(__clang_version__)
        constexpr std::string_view kCompiler = "clang " __clang_version__;
#elif defined(__GNUC__)
        constexpr std::string_view kCompiler = "gcc";
#elif defined(_MSC_VER)
        constexpr std::string_view kCompiler = "msvc";
#else
        constexpr std::string_view kCompiler = "unknown";
#endif
        std::vector<std::string_view> features;
#if defined(BOOST_COROSIO_HAVE_LIBURING) && BOOST_COROSIO_HAVE_LIBURING
        features.push_back("io-uring");
#endif
#ifdef NEXUS_RUNTIME_ONLY
        features.push_back("runtime-only");
#endif
#ifdef NEXUS_CLIENT_ONLY
        features.push_back("client-only");
#endif
#ifdef NEXUS_ENABLE_CONTROL_HTTP
        features.push_back("control-http");
#endif
#ifdef NEXUS_ENABLE_FAKEIP
        features.push_back("dns-fakeip");
#endif
#ifdef NEXUS_ENABLE_TUN
        features.push_back("tun-inbound");
#endif
#ifdef NEXUS_ENABLE_VLESS
        features.push_back("vless");
#endif
#ifdef NEXUS_ENABLE_TROJAN
        features.push_back("trojan");
#endif
#ifdef NEXUS_ENABLE_ANYTLS
        features.push_back("anytls");
#endif
#ifdef NEXUS_ENABLE_SS2022_CLIENT
        features.push_back("ss2022-client");
#endif
#ifdef NEXUS_ENABLE_HY2
        features.push_back("hy2");
#elif defined(NEXUS_ENABLE_HY2_CLIENT)
        features.push_back("hy2-client");
#endif
#ifdef NEXUS_ENABLE_TUIC
        features.push_back("tuic");
#elif defined(NEXUS_ENABLE_TUIC_CLIENT)
        features.push_back("tuic-client");
#endif
#ifdef NEXUS_ENABLE_MASQUE
        features.push_back("masque");
#endif
#ifdef NEXUS_ENABLE_MASQUE_OUTBOUND
        features.push_back("masque-outbound");
#endif
#ifdef NEXUS_ENABLE_WIREGUARD
        features.push_back("wireguard");
#endif
#ifdef NEXUS_ENABLE_SHADOWTLS
        features.push_back("shadowtls");
#endif
#ifdef NEXUS_ENABLE_SSH
        features.push_back("ssh");
#endif
#ifdef NEXUS_ENABLE_NAIVE
        features.push_back("naive");
#endif
#ifdef NEXUS_ENABLE_KTLS
        features.push_back("ktls");
#endif
#ifdef NEXUS_ENABLE_NTP
        features.push_back("ntp");
#endif
#ifdef NEXUS_ENABLE_OPENVPN
        features.push_back("openvpn");
#endif
#ifdef NEXUS_ENABLE_OPENCONNECT
        features.push_back("openconnect");
#endif
#ifdef NEXUS_ENABLE_TOR
        features.push_back("tor");
#endif
#ifdef NEXUS_ENABLE_GRPC_VLESS
        features.push_back("grpc-vless");
#endif
#ifdef NEXUS_ENABLE_XHTTP_VLESS
        features.push_back("xhttp-vless");
#endif
#ifdef NEXUS_DNS_RESPONSE
        features.push_back("dns-response");
#endif
        features.push_back("socks-udp");
        if (as_json) {
            std::string fl = "[";
            for (std::size_t i = 0; i < features.size(); ++i) {
                if (i) fl.push_back(',');
                fl += encoding::json_quote(features[i]);
            }
            fl.push_back(']');
            std::cout << std::format(
                "{{\"version\":{},\"os\":{},\"arch\":{},\"backend\":{},\"cpp_standard\":\"C++26\",\"cplusplus\":{},\"compiler\":{},\"features\":{}}}\n",
                encoding::json_quote(kVersion), encoding::json_quote(kOs), encoding::json_quote(kArch),
                encoding::json_quote(backend), static_cast<long>(__cplusplus),
                encoding::json_quote(kCompiler), fl);
            return 0;
        }
        std::cout << std::format("nexus {} ({}/{})\nbackend: {}\nstandard: C++26 ({})\ncompiler: {}\nfeatures:",
            kVersion, kOs, kArch, backend, static_cast<long>(__cplusplus), kCompiler);
        if (features.empty()) std::cout << " none";
        else for (auto f : features) std::cout << ' ' << f;
        std::cout << '\n';
        return 0;
    }
}

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--cleanup-tun")
        return cli::tun_enabled::cleanup_tun();
    cli::ensure_http_fetchers_registered();
    while (argc>=2 && (std::string_view(argv[1])=="-D" || std::string_view(argv[1])=="--directory")) {
        if (argc<3) { std::cerr << "-D/--directory requires a directory path\n"; return 2; }
        std::error_code ec;
        auto dir=std::filesystem::canonical(argv[2],ec);
        if (ec || !std::filesystem::is_directory(dir,ec)) {
            std::cerr << "working directory is not accessible: " << argv[2] << '\n';
            return 2;
        }
        route_config::set_working_directory(std::move(dir));
        argc-=2; argv+=2;
    }
    if (argc >= 2 && (std::string_view(argv[1]) == "--version" || std::string_view(argv[1]) == "-V")) {
        return print_version(argc - 1, argv + 1);
    }
    if (argc == 1 || (argc == 2 && std::string_view(argv[1]) == "--help")) {
        help(argc == 1 ? std::cerr : std::cout);
        return argc == 1 ? 2 : 0;
    }
    auto selected = cli::find_command(runtime_commands, argv[1]);
    if (!selected) selected = cli::find_command(nexus_management_commands(), argv[1]);
    if (!selected) { std::cerr << "unknown command: " << argv[1] << '\n'; help(std::cerr); return 2; }
    return selected->run(argc - 1, argv + 1);
}
