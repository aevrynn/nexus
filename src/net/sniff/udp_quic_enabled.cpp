module sniff.udp_quic;
import std;
import sniff.quic;

namespace sniff {
    auto make_quic_probe(std::size_t max_crypto_bytes) -> std::unique_ptr<QuicProbe> {
        return std::unique_ptr<QuicProbe>(new QuicProbe(max_crypto_bytes));
    }

    namespace {
        auto classify(QuicSniffResult result) -> QuicProbeResult {
            switch (result.status) {
            case QuicSniffStatus::need_more: return {QuicProbeStatus::waiting, {}};
            case QuicSniffStatus::matched:
                return {QuicProbeStatus::matched,
                    result.server_name ? std::optional<std::string>(std::string(*result.server_name)) : std::nullopt,
                    result.client ? std::optional<std::string>(std::string(*result.client)) : std::nullopt};
            case QuicSniffStatus::not_initial:
            case QuicSniffStatus::authentication_failed:
            case QuicSniffStatus::unsupported: return {QuicProbeStatus::unrelated, {}};
            case QuicSniffStatus::malformed:
            case QuicSniffStatus::too_large: return {QuicProbeStatus::unknown, {}};
            }
            return {QuicProbeStatus::unknown, {}};
        }
    }

    auto QuicProbe::feed(std::span<std::uint8_t const> packet) -> QuicProbeResult {
        return classify(parser_.feed(packet));
    }

    auto sniff_quic_datagram(std::span<std::uint8_t const> packet, std::size_t max_crypto_bytes) -> QuicProbeResult {
        if (!looks_like_quic_long_header(packet)) return {QuicProbeStatus::unrelated, {}};
        QuicSniffer parser(max_crypto_bytes);
        return classify(parser.feed(packet));
    }
}
