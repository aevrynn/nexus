module cli.gen_tools;

import std;
import cli.commands;
import diagnostics.udp_probe;

namespace cli {
    auto nexus_tools_udp_probe(int argc, char** argv) -> int {
        constexpr cli::Usage usage{
            "usage: {} tools udp-probe --kind <ntp|dns|stun> [--target <host:port|ip:port>] "
            "[--socks5 <host:port>] [--timeout-ms 3000] [--attempts 2] [--json]\n"
            "  note: --socks5 requires a numeric IP --target (<ip:port>).\n"};
        if (argc >= 2 && std::string_view(argv[1]) == "--help") { std::cout << usage; return 0; }
        diagnostics::UdpProbeOptions opts{}; bool json_out = false;
        for (int i = 1; i < argc; ++i) {
            std::string_view a = argv[i];
            auto next = [&]() -> std::expected<std::string_view, int> {
                if (i + 1 >= argc || std::string_view(argv[i + 1]).empty()) { std::cerr << "missing value for " << a << '\n'; return std::unexpected(2); }
                return std::string_view(argv[++i]);
            };
            auto parse_u32 = [&](std::string_view s) -> std::expected<std::uint32_t, int> {
                std::uint32_t v = 0; auto [e, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
                if (ec != std::errc{} || e != s.data() + s.size()) { std::cerr << "invalid integer: " << s << '\n'; return std::unexpected(2); }
                return v;
            };
            if (a == "--json") json_out = true;
            else if (a == "--kind") { auto v = next(); if (!v) return v.error(); opts.kind = std::string(*v); }
            else if (a == "--target") { auto v = next(); if (!v) return v.error(); opts.target = std::string(*v); }
            else if (a == "--socks5") { auto v = next(); if (!v) return v.error(); opts.socks5_proxy = std::string(*v); }
            else if (a == "--timeout-ms") { auto v = next(); if (!v) return v.error(); auto n = parse_u32(*v); if (!n) return n.error(); opts.timeout_ms = *n; }
            else if (a == "--attempts") { auto v = next(); if (!v) return v.error(); auto n = parse_u32(*v); if (!n) return n.error(); opts.attempts = *n; }
            else { std::cerr << "unknown option: " << a << '\n' << usage; return 2; }
        }
        if (opts.kind.empty()) { std::cerr << usage; return 2; }
        auto res = diagnostics::run_udp_probe(opts);
        if (json_out) { std::cout << diagnostics::serialize_udp_probe_json(res); return res.ok ? 0 : 1; }
        if (!res.ok) { std::cerr << "udp-probe (" << res.kind << "): " << res.error << '\n'; return 1; }
        std::cout << res.kind << " ok (" << res.rtt_ms << " ms, " << res.detail << ")\n";
        return 0;
    }
}
