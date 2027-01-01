export module relay.sni_demux;
import std;

export namespace relay {
    enum class SniPeekStatus : std::uint8_t { incomplete, matched, non_tls, malformed };

    // Both views borrow the inspected ClientHello. Match them before the next read.
    struct SniPeekResult {
        SniPeekStatus status = SniPeekStatus::incomplete;
        std::string_view server_name;
        std::span<std::uint8_t const> alpn_protocols;
    };

    struct DemuxRule {
        std::string host_pattern; // exact host or "*.domain.tld"
        std::string required_alpn; // empty matches any ALPN
    };

    [[nodiscard]] auto inspect_client_hello(std::span<std::uint8_t const> bytes) noexcept -> SniPeekResult;
    [[nodiscard]] auto match_sni_rule(std::span<DemuxRule const> rules, SniPeekResult const& hello) noexcept
        -> std::optional<std::size_t>;
}
