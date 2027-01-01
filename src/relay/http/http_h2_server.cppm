module relay:http_h2_server;
import std;
import :http_buffers;
import :http_stream;
import :http_h2_connect;
import http2.headers;
import http2.client_types;
import http2.server_streams;
import :http_h2_stream_io;
import capy;

namespace relay::http_stream {
    template<class Lower>
    class H2ServerStream {
        H2ServerStreamIo<Lower> wire_;
        Channel exchange_;
        WriteBuffer encoded_;

    public:
        H2ServerStream(H2ServerDriver<Lower>& driver, http2::StreamTicket ticket) noexcept : wire_(driver, ticket) {}

        auto exchange() noexcept -> Channel& { return exchange_; }
        auto inspect() noexcept { return wire_.inspect(); }
        auto wait(Deadline until = {}) { return wire_.wait(until); }

        auto respond(std::span<http2::FieldView const> fields, bool end_stream) -> bool {
            return wire_.respond(fields, end_stream);
        }
        auto send_raw_chunk(std::span<std::uint8_t const> bytes, bool end_stream, Deadline until = {}) {
            return wire_.send_raw_chunk(bytes, end_stream, until);
        }

        auto reply(Output& out, bool local) -> bool {
            Storage<http2::FieldView, 8> scratch(out.wire_count());
            auto fields = out.wire(scratch, [](std::string_view name, std::string_view value) {
                return http2::FieldView{name, value};
            });
            return wire_.respond(fields, local && out.body().empty());
        }

        auto finish_local(std::span<std::uint8_t const> body, Deadline until) -> capy::task<bool> {
            if (!body.empty()) co_return co_await wire_.send_raw_chunk(body, true, until);
            co_return co_await wire_.wait_sent(until);
        }

        auto read(std::span<std::uint8_t> out, Deadline until = {})
            -> capy::task<std::expected<std::size_t, std::string>> {
            if (out.empty()) co_return std::size_t{0};
            for (;;) {
                auto res = wire_.pull(out);
                if (!res) co_return std::unexpected("HTTP/2 server pull failed");
                if (*res) {
                    if (!**res) {
                        if (!exchange_.finish()) co_return std::unexpected("truncated HTTP/2 frame");
                        co_return std::size_t{0};
                    }
                    if (!exchange_.reading()) co_return **res;
                    // pull has already returned the stream credit. Consume
                    // the entire chunk even if a filter stops at a frame.
                    auto chunk = out.first(**res);
                    std::size_t written = 0;
                    while (!chunk.empty()) {
                        auto decoded = exchange_.decode(chunk, chunk);
                        if (!decoded) co_return std::unexpected("HTTP/2 stream decoding failed");
                        if (decoded->written && out.data() + written != chunk.data())
                            std::memmove(out.data() + written, chunk.data(), decoded->written);
                        written += decoded->written;
                        chunk = chunk.subspan(decoded->consumed);
                    }
                    if (written) co_return written;
                    continue;
                }
                if (!co_await wire_.wait(until))
                    co_return std::unexpected("HTTP/2 server read closed");
            }
        }

        auto send(std::span<std::uint8_t const> in, Deadline until = {}) -> capy::task<bool> {
            if (in.empty()) co_return true;
            std::span<std::uint8_t const> wire = in;
            if (exchange_.writing()) {
                if (!exchange_.encode(in, encoded_)) { wire_.cancel(); co_return false; }
                wire = encoded_.bytes();
            }
            while (!wire.empty()) {
                auto chunk = wire.first(std::min<std::size_t>(wire.size(), 1024 * 1024));
                if (!co_await wire_.send_raw_chunk(chunk, false, until)) co_return false;
                wire = wire.subspan(chunk.size());
            }
            if (!encoded_.empty() && !exchange_.writing()) encoded_ = {};
            co_return true;
        }

        auto close_output(Deadline until = {}) -> capy::task<bool> {
            return wire_.close_output(until);
        }

        auto cancel() noexcept -> void { wire_.cancel(); }
    };
}
