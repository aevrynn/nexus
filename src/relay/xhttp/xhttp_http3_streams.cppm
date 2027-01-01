module relay:xhttp_http3_streams;
import std;
import http2.headers;
import quic.http3_stream_table;
import nghttp3;
import ngtcp2;
import :http_input_ring;

namespace relay::http_channel {
    namespace h3 = ::nghttp3;
    namespace q = ::ngtcp2;
    inline constexpr std::size_t h3_window = 128 * 1024;
    static_assert(std::has_single_bit(h3_window));

    using http_stream::LazyInputRing;

    inline auto h3_field(std::string_view key, std::string_view value) noexcept -> h3::nghttp3_nv {
        return {reinterpret_cast<std::uint8_t const*>(key.data()), reinterpret_cast<std::uint8_t const*>(value.data()),
            key.size(), value.size(), h3::nv_flag_none};
    }

    struct Http3StreamState {
        LazyInputRing input{h3_window};
        std::vector<http2::Header> headers;
        std::vector<std::uint8_t> output;
        std::size_t header_bytes = 0, acked = 0;
        std::uint16_t status_code = 0;
        bool accepted = false, complete = false, failed = false, closed = false, retired = false, abort = false;
        bool remote_end = false, fin_requested = false, fin_written = false, supplied = false, credited = false;
    };

    template<class Registry, bool ServerSide, std::size_t Streams>
    using Http3Streams = quic::Http3StreamTable<Registry, Http3StreamState, ServerSide, Streams>;
}
