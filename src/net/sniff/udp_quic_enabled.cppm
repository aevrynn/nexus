export module sniff.udp_quic;
import std;
export import sniff.stun;
export import sniff.extra;
import sniff.quic;

export namespace sniff {
    inline constexpr std::size_t kDefaultSniffMaxCryptoBytes = kDefaultQuicMaxCryptoBytes;
    enum class QuicProbeStatus { waiting, matched, unknown, unrelated };
    struct QuicProbeResult {
        QuicProbeStatus status = QuicProbeStatus::unknown;
        std::optional<std::string> domain;
        std::optional<std::string> client{};
    };
    class QuicProbe {
        QuicSniffer parser_;
        explicit QuicProbe(std::size_t max_crypto_bytes) noexcept : parser_(max_crypto_bytes) {}
        friend auto make_quic_probe(std::size_t) -> std::unique_ptr<QuicProbe>;
    public:
        ~QuicProbe() = default;
        QuicProbe(QuicProbe const&) = delete;
        auto operator=(QuicProbe const&) -> QuicProbe& = delete;
        [[nodiscard]] auto feed(std::span<std::uint8_t const>) -> QuicProbeResult;
    };
    // Returns null when this build has no QUIC sniffing. The caller bounds
    // probe count, lifetime and packet storage for each authenticated flow.
    // max_crypto_bytes == 0 means unbounded; default 65535 aligns with sing-box.
    [[nodiscard]] auto make_quic_probe(std::size_t max_crypto_bytes = kDefaultSniffMaxCryptoBytes) -> std::unique_ptr<QuicProbe>;
    // A match requires a complete ClientHello.
    [[nodiscard]] auto sniff_quic_datagram(std::span<std::uint8_t const>, std::size_t max_crypto_bytes = kDefaultSniffMaxCryptoBytes) -> QuicProbeResult;
}
