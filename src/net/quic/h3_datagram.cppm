export module quic.h3_datagram;
import std;
import quic.varint;

export namespace quic {
    // RFC 9297: only client-initiated bidirectional request streams can own
    // HTTP/3 Datagrams. The caller enforces SETTINGS and stream lifetime.
    inline constexpr std::uint64_t max_quarter_stream_id = (std::uint64_t{1} << 60) - 1;
    inline constexpr std::size_t max_udp_payload = 65527;
    enum class DatagramError { malformed, invalid_stream, buffer_too_small };

    // The view borrows the input through the last payload consumer.
    struct Http3DatagramView {
        std::uint64_t stream_id = 0;
        std::span<std::uint8_t const> payload;
    };
    // A malformed HTTP/3 prefix maps to H3_DATAGRAM_ERROR at the connection.
    inline auto parse_http3_datagram(std::span<std::uint8_t const> input) noexcept
        -> std::expected<Http3DatagramView, DatagramError> {
        auto quarter = read_varint(input);
        if (quarter.status != VarintStatus::accepted || quarter.value > max_quarter_stream_id)
            return std::unexpected(DatagramError::malformed);
        return Http3DatagramView{quarter.value * 4, input.subspan(quarter.consumed)};
    }

    // Writes only the prefix: callers own/retain the payload and must check
    // the native QUIC DATAGRAM capacity before committing the complete packet.
    inline auto write_http3_datagram_prefix(std::span<std::uint8_t> output, std::uint64_t stream_id) noexcept
        -> std::expected<std::size_t, DatagramError> {
        if (stream_id > max_varint || (stream_id & 3)) return std::unexpected(DatagramError::invalid_stream);
        auto size = write_varint(output, stream_id / 4);
        if (!size) return std::unexpected(DatagramError::buffer_too_small);
        return *size;
    }
}
