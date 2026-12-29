import std;
import corosio;
import cli.commands;
import cli.tun_enabled;
import cli.host_platform;
import encoding.json;

auto nexus_run(int argc, char** argv) -> int;
auto nexus_check(int argc, char** argv) -> int;
#if defined(MCPP_FEATURE_MANAGEMENT) && !defined(NEXUS_RUNTIME_ONLY)
auto nexus_management_commands() -> cli::Commands;
#endif

namespace {
    auto print_version(int argc, char** argv) -> int;
    constexpr cli::Command runtime_commands[] = {
        {"run", nexus_run},
        {"check", nexus_check},
        {"version", print_version},
    };

    auto print_version(int argc, char** argv) -> int {
        auto as_json = cli::version_options(argc, argv, cli::runtime_binary);
        if (!as_json) return as_json.error();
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
#if defined(NEXUS_RUNTIME_ONLY) || !defined(MCPP_FEATURE_MANAGEMENT)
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
#ifdef MCPP_FEATURE_SNELL
        features.push_back("snell");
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
        if (*as_json) {
            std::string fl = "[";
            for (std::size_t i = 0; i < features.size(); ++i) {
                if (i) fl.push_back(',');
                fl += encoding::json_quote(features[i]);
            }
            fl.push_back(']');
            std::cout << std::format(
                "{{\"version\":{},\"os\":{},\"arch\":{},\"backend\":{},\"cpp_standard\":\"C++26\",\"cplusplus\":{},\"compiler\":{},\"features\":{}}}\n",
                encoding::json_quote(cli::version), encoding::json_quote(kOs), encoding::json_quote(kArch),
                encoding::json_quote(backend), static_cast<long>(__cplusplus),
                encoding::json_quote(kCompiler), fl);
            return 0;
        }
        std::cout << std::format("{} {} ({}/{})\nbackend: {}\nstandard: C++26 ({})\ncompiler: {}\nfeatures:",
            cli::runtime_binary, cli::version, kOs, kArch, backend, static_cast<long>(__cplusplus), kCompiler);
        if (features.empty()) std::cout << " none";
        else for (auto f : features) std::cout << ' ' << f;
        std::cout << '\n';
        return 0;
    }
}

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--cleanup-tun")
        return cli::tun_enabled::cleanup_tun();
    cli::Commands extra;
#if defined(MCPP_FEATURE_MANAGEMENT) && !defined(NEXUS_RUNTIME_ONLY)
    extra = nexus_management_commands();
#endif
    return cli::run_commands(argc, argv, cli::runtime_binary, runtime_commands, extra);
}
