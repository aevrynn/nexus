module cli.gen_tools;
import std;
import cli.commands;
import platform.ip_address;
import platform.os_socket;
#ifdef NEXUS_HTTP_CLIENT
import cli.tools_fetch;
#endif

namespace cli {
    namespace {
        auto parse_host_port(std::string_view spec) -> std::optional<std::pair<std::string, std::uint16_t>> {
            auto parsed = platform::split_host_port(spec);
            if (!parsed) return {};
            return std::pair{std::string(parsed->host), parsed->port};
        }
    }

    auto probe_tcp_connect(std::string_view host, std::uint16_t port, std::uint32_t timeout_ms)
        -> std::expected<double, std::string> {
        double ms = 0.0;
        auto sock = platform::tcp_connect_timed(host, port, timeout_ms, nullptr, &ms);
        if (!sock) return std::unexpected(sock.error());
        return ms;
    }

    auto nexus_tools(int argc, char** argv) -> int {
        auto usage = [] {
            std::cerr << "usage:\n  " << cli::management_binary << " tools connect <host:port> [--timeout-ms N]\n"
                      << "  " << cli::management_binary << " tools fetch <url> [--config path] [--outbound tag] [--method GET|HEAD|POST] [--body text] [--header \"K: V\"] [--http auto|1.1|2|3] [--timeout-ms N] [--json]\n";
        };
        if (argc < 2 || std::string_view(argv[1]) == "--help") { usage(); return argc < 2 ? 2 : 0; }
        std::string_view sub = argv[1];
        if (sub == "fetch") {
#ifdef NEXUS_HTTP_CLIENT
            return fetch::tools_fetch_main(argc - 1, argv + 1);
#else
            std::cerr << management_binary << " tools fetch requires the http-client build feature\n";
            return 1;
#endif
        }
        auto parse_u32 = [](std::string_view s) -> std::optional<std::uint32_t> {
            std::uint32_t v = 0;
            auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
            if (ec != std::errc{} || end != s.data() + s.size() || !v) return std::nullopt;
            return v;
        };
        std::uint32_t timeout_ms = 5000;
        if (sub == "connect") {
            if (argc < 3 || std::string_view(argv[2]) == "--help") {
                std::cerr << "usage: " << cli::management_binary << " tools connect <host:port> [--timeout-ms N]\n";
                return (argc >= 3 && std::string_view(argv[2]) == "--help") ? 0 : 2;
            }
            auto hp = parse_host_port(argv[2]);
            if (!hp) { std::cerr << "invalid host:port\n"; return 2; }
            for (int i = 3; i < argc; ++i) {
                if (std::string_view(argv[i]) == "--timeout-ms" && i + 1 < argc) {
                    auto v = parse_u32(argv[++i]);
                    if (!v) { std::cerr << "invalid --timeout-ms\n"; return 2; }
                    timeout_ms = *v;
                } else { std::cerr << "unknown option: " << argv[i] << '\n'; return 2; }
            }
            auto rtt = probe_tcp_connect(hp->first, hp->second, timeout_ms);
            if (!rtt) { std::cerr << rtt.error() << '\n'; return 1; }
            std::cout << std::format("connected to {}:{} in {:.2f} ms\n", hp->first, hp->second, *rtt);
            return 0;
        }
        std::cerr << "unknown tools subcommand: " << sub << '\n';
        usage();
        return 2;
    }
}
