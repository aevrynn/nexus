module relay:http_channel_http3_channel;
import std;
import nghttp3;
import capy;
import corosio;
import :types;
import :http_h3_stream_io;
import :http_channel_http1;
import :http_channel_http3_streams;

namespace relay::http_channel {
    template<class Bundle, class Driver>
    class Http3Channel {
        Bundle& bundle_;
        Driver& driver_;

    public:
        Http3Channel(Bundle& bundle, Driver& driver) noexcept : bundle_(bundle), driver_(driver) {}
        auto wait(Deadline deadline = {}) -> capy::task<bool> {
            return http_stream::wait_h3_stream_change(bundle_, driver_, deadline);
        }
        auto state(std::int64_t id) noexcept { return bundle_.hooks.find(id); }
        auto respond(std::int64_t id, std::span<h3::nghttp3_nv const> fields, bool body) -> bool {
            return http_stream::respond_h3_stream(bundle_, driver_, id, fields, body);
        }
        auto body(std::int64_t id, std::span<std::uint8_t const> bytes, bool fin) -> bool {
            auto* stream = state(id);
            if (!stream || stream->failed || stream->closed || stream->fin_requested || !stream->output.empty()) return false;
            stream->output.assign(bytes);
            stream->fin_requested = fin;
            if (bundle_.app.h3().resume(id)) {
                release(id);
                return false;
            }
            driver_.notify();
            return true;
        }
        auto read(std::int64_t id, std::span<std::uint8_t> output, Deadline until) -> capy::task<std::expected<std::size_t, IoError>> {
            if (output.empty()) co_return 0;
            for (;;) {
                auto* stream = state(id);
                if (!stream || stream->failed || stream->retired || bundle_.hooks.dead) co_return std::unexpected(IoError::io);
                auto data = stream->input.peek();
                if (!data.empty()) {
                    auto size = std::min(output.size(), data.size());
                    if (stream->closed) bundle_.app.discard_body(size);
                    else if (!bundle_.app.consume_body(id, size)) co_return std::unexpected(IoError::io);
                    std::ranges::copy(data.first(size), output.begin());
                    stream->input.consume(size);
                    driver_.notify();
                    co_return size;
                }
                if (stream->remote_end) co_return 0;
                if (!co_await wait(until))
                    co_return std::unexpected(until && Clock::now() >= *until ? IoError::timeout : IoError::io);
            }
        }
        auto wait_sent(std::int64_t id, bool fin, Deadline until) -> capy::task<bool> {
            for (;;) {
                auto* stream = state(id);
                if (!stream || stream->failed || stream->retired || bundle_.hooks.dead) co_return false;
                if constexpr (!std::remove_cvref_t<decltype(bundle_.hooks)>::is_server) {
                    if (stream->complete && stream->status_code != 200) co_return false;
                }
                if (fin ? stream->fin_written : stream->output.empty()) co_return true;
                if (!co_await wait(until)) co_return false;
            }
        }
        auto release(std::int64_t id) noexcept -> void {
            http_stream::retire_h3_stream(bundle_, driver_, id);
        }
    };
}
