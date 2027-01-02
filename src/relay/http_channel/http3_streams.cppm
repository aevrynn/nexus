module relay:http_channel_http3_streams;
import :http_h3_stream_io;
import std;
import quic.http3_stream_table;
import nghttp3;
import ngtcp2;

namespace relay::http_channel {
    namespace h3 = ::nghttp3;
    namespace q = ::ngtcp2;
    struct Http3StreamState : http_stream::H3ByteStream {
        std::uint16_t status_code = 0;
    };

    template<class Registry, bool ServerSide, std::size_t Streams>
    using Http3Streams = quic::Http3StreamTable<Registry, Http3StreamState, ServerSide, Streams>;
}
