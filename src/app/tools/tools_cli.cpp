module cli.gen_tools;
import std;
import cli.commands;
import cli.stun_rfc5780;
import crypto;
import encoding.json;
import platform.ip_address;
import platform.os_socket;
import sniff.stun;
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

        auto format_stun_mapped(std::span<std::uint8_t const> pkt) -> std::optional<std::string> {
            std::size_t off = 20;
            std::optional<std::string> fallback_mapped;
            while (off + 4 <= pkt.size()) {
                std::uint16_t type = (std::uint16_t(pkt[off]) << 8) | pkt[off + 1];
                std::uint16_t len = (std::uint16_t(pkt[off + 2]) << 8) | pkt[off + 3];
                off += 4;
                if (off + len > pkt.size()) break;
                if ((type == 0x0020 || type == 0x0001) && len >= 8) {
                    bool xored = (type == 0x0020);
                    std::uint8_t fam = pkt[off + 1];
                    std::uint16_t port = (std::uint16_t(pkt[off + 2]) << 8) | pkt[off + 3];
                    if (xored) port ^= 0x2112u;
                    if (fam == 0x01 && len >= 8) {
                        std::array<std::uint8_t, 4> addr{pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]};
                        if (xored) {
                            addr[0] ^= 0x21; addr[1] ^= 0x12; addr[2] ^= 0xa4; addr[3] ^= 0x42;
                        }
                        auto formatted = std::format("{}:{}", platform::format_ipv4(addr), port);
                        if (xored) return formatted;
                        fallback_mapped = std::move(formatted);
                    } else if (fam == 0x02 && len >= 20) {
                        std::array<std::uint8_t, 16> addr{};
                        std::copy_n(pkt.begin() + static_cast<std::ptrdiff_t>(off + 4), 16, addr.begin());
                        if (xored) {
                            for (std::size_t i = 0; i < 16; ++i) addr[i] ^= pkt[4 + i];
                        }
                        auto formatted = std::format("[{}]:{}", platform::format_ipv6(addr), port);
                        if (xored) return formatted;
                        fallback_mapped = std::move(formatted);
                    }
                }
                off += (len + 3u) & ~3u;
            }
            return fallback_mapped;
        }
    }

    auto probe_tcp_connect(std::string_view host, std::uint16_t port, std::uint32_t timeout_ms)
        -> std::expected<double, std::string> {
        double ms = 0.0;
        auto sock = platform::tcp_connect_timed(host, port, timeout_ms, nullptr, &ms);
        if (!sock) return std::unexpected(sock.error());
        return ms;
    }

    auto probe_stun_server(std::string_view host, std::uint16_t port, std::uint32_t timeout_ms)
        -> std::expected<std::string, std::string> {
        auto const endpoints = platform::resolve_socket_endpoints(host, port, true);
        if (endpoints.empty()) return std::unexpected("STUN server resolution failed");

        std::array<std::uint8_t, 20> req{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42};
        if (!crypto::random_bytes(std::span(req).subspan(8, 12)))
            return std::unexpected("random_bytes failed");

        for (auto const& ep : endpoints) {
            auto sock = platform::open_udp_probe_socket(ep.family);
            if (!sock) continue;
            auto const t0 = std::chrono::steady_clock::now();
            if (!platform::socket_sendto_peer(sock.get(), ep, req)) continue;
            if (!platform::wait_socket_ready(sock.get(), false, timeout_ms)) continue;
            std::array<std::uint8_t, 1024> rx{};
            platform::SocketPeer src{};
            auto const n = platform::socket_recvfrom_peer(sock.get(), rx, &src);
            if (n < 20 || src.family != ep.family || src.port != ep.port ||
                (ep.family == 6 && src.scope_id != ep.scope_id) ||
                std::memcmp(src.address.data(), ep.address.data(), ep.family == 6 ? 16 : 4) != 0)
                continue;
            auto pkt = std::span(rx).first(static_cast<std::size_t>(n));
            if (!sniff::stun_datagram(pkt) || !std::ranges::equal(pkt.subspan(8, 12), std::span(req).subspan(8, 12))) continue;
            auto mapped = format_stun_mapped(pkt);
            if (!mapped) continue;
            auto rtt = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            return std::format("{} ({:.2f} ms)", *mapped, rtt);
        }
        return std::unexpected("STUN probe failed or timed out");
    }

    auto nexus_tools(int argc, char** argv) -> int {
        auto usage = [] {
            std::cerr << "usage:\n  " << cli::management_binary << " tools connect <host:port> [--timeout-ms N]\n"
                      << "  " << cli::management_binary << " tools stun [--server host:port] [--timeout-ms N] [--full] [--json]\n"
                      << "  " << cli::management_binary << " tools fetch <url> [--config path] [--outbound tag] [--method GET|HEAD|POST] [--body text] [--header \"K: V\"] [--http auto|1.1|2|3] [--timeout-ms N] [--json]\n"
                      << "  " << cli::management_binary << " tools udp-probe --kind <ntp|dns|stun> [--target <host:port|ip:port>] [--socks5 host:port] [--timeout-ms 3000] [--attempts 2] [--json]\n";
        };
        if (argc < 2 || std::string_view(argv[1]) == "--help") { usage(); return argc < 2 ? 2 : 0; }
        std::string_view sub = argv[1];
        if (sub == "udp-probe") return nexus_tools_udp_probe(argc - 1, argv + 1);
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
        if (sub == "stun") {
            std::string_view srv = "stun.cloudflare.com:3478";
            bool full = false, as_json = false;
            for (int i = 2; i < argc; ++i) {
                std::string_view opt = argv[i];
                if (opt == "--help") {
                    std::cout << "usage: " << cli::management_binary << " tools stun [--server host:port] [--timeout-ms N] [--full] [--json]\n";
                    return 0;
                }
                if (opt == "--full") { full = true; continue; }
                if (opt == "--json") { as_json = true; continue; }
                if (opt == "--server" && i + 1 < argc) { srv = argv[++i]; continue; }
                if (opt == "--timeout-ms" && i + 1 < argc) {
                    auto v = parse_u32(argv[++i]);
                    if (!v) { std::cerr << "invalid --timeout-ms\n"; return 2; }
                    timeout_ms = *v;
                    continue;
                }
                std::cerr << "unknown stun option: " << opt << '\n';
                return 2;
            }
            auto hp = parse_host_port(srv);
            if (!hp) { std::cerr << "invalid STUN host:port\n"; return 2; }
            if (full) {
                auto rep = stun::probe_nat_behavior(hp->first, hp->second, timeout_ms);
                if (!rep) { std::cerr << rep.error() << '\n'; return 1; }
                std::cout << (as_json ? stun::format_report_json(*rep) : stun::format_report_text(*rep));
                return 0;
            }
            auto res = probe_stun_server(hp->first, hp->second, timeout_ms);
            if (!res) { std::cerr << res.error() << '\n'; return 1; }
            if (as_json) {
                std::cout << std::format("{{\"server\":{},\"result\":{}}}\n",
                    encoding::json_quote(srv), encoding::json_quote(*res));
            } else {
                std::cout << *res << '\n';
            }
            return 0;
        }
        std::cerr << "unknown tools subcommand: " << sub << '\n';
        usage();
        return 2;
    }
}
