export module sniff.udp_quic;
import std;
export import sniff.stun;
export import sniff.extra;

export namespace sniff {
    inline constexpr std::size_t kDefaultSniffMaxCryptoBytes = 65535;
    enum class QuicProbeStatus { waiting, matched, unknown, unrelated };
    struct QuicProbeResult {
        QuicProbeStatus status = QuicProbeStatus::unknown;
        std::optional<std::string> domain;
        std::optional<std::string> client{};
    };
    class QuicProbe {
        QuicProbe() = default;
        friend auto make_quic_probe(std::size_t) -> std::unique_ptr<QuicProbe>;
    public:
        ~QuicProbe() = default;
        QuicProbe(QuicProbe const&) = delete;
        auto operator=(QuicProbe const&) -> QuicProbe& = delete;
        [[nodiscard]] auto feed(std::span<std::uint8_t const>) -> QuicProbeResult {
            return {QuicProbeStatus::unknown, {}};
        }
    };
    // Returns null when this build has no QUIC sniffing. The caller bounds
    // probe count, lifetime and packet storage for each authenticated flow.
    [[nodiscard]] inline auto make_quic_probe(std::size_t = kDefaultSniffMaxCryptoBytes) -> std::unique_ptr<QuicProbe> { return {}; }
    // A match requires a complete ClientHello.
    [[nodiscard]] inline auto sniff_quic_datagram(std::span<std::uint8_t const>, std::size_t = kDefaultSniffMaxCryptoBytes) -> QuicProbeResult { return {}; }
}
