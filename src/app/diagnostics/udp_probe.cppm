export module diagnostics.udp_probe;
import std;

export namespace diagnostics {
    struct UdpProbeOptions {
        std::string kind;
        std::string target;
        std::string socks5_proxy;
        std::uint32_t timeout_ms = 3000;
        std::uint32_t attempts = 2;
    };

    struct UdpProbeResult {
        bool ok = false;
        std::string kind;
        bool via_socks5 = false;
        std::uint64_t rtt_ms = 0;
        std::uint32_t attempts = 0;
        std::string detail;
        std::string error;
    };

    [[nodiscard]] auto run_udp_probe(UdpProbeOptions const& opts) -> UdpProbeResult;
    [[nodiscard]] auto serialize_udp_probe_json(UdpProbeResult const& result) -> std::string;
}
