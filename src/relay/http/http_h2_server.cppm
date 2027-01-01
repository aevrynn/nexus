module relay:http_h2_server;
import std;
import :http_buffers;
import :http_stream;
import :http_h2_connect;
import http2.headers;
import http2.client_types;
import http2.server_streams;
import http2.driver;
import capy;

namespace relay::http_stream {
    struct H2ServerDriverPolicy {
        using Failure = http2::ClientFailure;
        static auto canceled_failure() noexcept -> Failure { return {http2::ClientError::canceled}; }
        static auto transport_failure(bool timeout) noexcept -> Failure {
            return {timeout ? http2::ClientError::timeout : http2::ClientError::transport};
        }
        static auto protocol_failure() noexcept -> Failure { return {http2::ClientError::http2}; }
        template<class Error>
        static auto read_failure(Error const&, bool timeout) noexcept -> Failure {
            return {timeout ? http2::ClientError::timeout : http2::ClientError::transport};
        }
        static auto input_complete(http2::ServerStreams const& session) noexcept -> bool {
            return session.draining() && session.all_closed();
        }
        static auto finish_after_drain(http2::ServerStreams const& session) noexcept -> bool {
            return input_complete(session);
        }
        static auto on_stop(http2::ServerStreams& session, Failure failure) noexcept -> void {
            session.cancel(failure);
        }
        template<class Driver>
        static auto after_receive(Driver&) noexcept -> void {}
    };

    template<class Lower>
    using H2ServerDriver = http2::detail::Driver<Lower, http2::ServerStreams, H2ServerDriverPolicy>;

    template<class Lower>
    class H2ServerStream {
        H2ServerDriver<Lower>& driver_;
        http2::StreamTicket ticket_;
        http_stream::Channel exchange_;
        WriteBuffer encoded_;
        bool responded_ = false;
        bool released_ = false;

    public:
        H2ServerStream(H2ServerDriver<Lower>& driver, http2::StreamTicket ticket) noexcept
            : driver_(driver), ticket_(ticket) {}
        ~H2ServerStream() { release(); }
        H2ServerStream(H2ServerStream const&) = delete;
        auto operator=(H2ServerStream const&) -> H2ServerStream& = delete;

        auto release() noexcept -> void {
            if (std::exchange(released_, true)) return;
            auto state = driver_.protocol().inspect(ticket_);
            bool reset = !state || !state->local_end || !state->remote_end;
            driver_.protocol().release(ticket_, reset);
            driver_.wake();
        }

        auto exchange() noexcept -> Channel& { return exchange_; }

        auto inspect() noexcept { return driver_.protocol().inspect(ticket_); }

        auto wait(Deadline until = {}) { return driver_.wait_change(until); }

        auto respond(std::span<http2::FieldView const> fields, bool end_stream) -> bool {
            if (!driver_.protocol().respond(ticket_, fields, end_stream)) return false;
            responded_ = true;
            driver_.wake();
            return true;
        }

        auto send_raw_chunk(std::span<std::uint8_t const> bytes, bool end_stream, Deadline until = {}) -> capy::task<bool> {
            if (!responded_) co_return false;
            for (;;) {
                auto res = driver_.protocol().provide(ticket_, {bytes, end_stream});
                if (!res) co_return false;
                if (*res) break;
                if (!co_await driver_.wait_change(until)) co_return false;
            }
            struct BorrowGuard {
                H2ServerStream& self;
                bool consumed = false;
                ~BorrowGuard() { if (!consumed) self.release(); }
            } guard{*this};
            driver_.wake();
            for (;;) {
                auto sent = driver_.protocol().tx_consumed(ticket_);
                if (!sent) co_return false;
                if (*sent) { guard.consumed = true; break; }
                if (!co_await driver_.wait_change(until)) co_return false;
            }
            if (end_stream) {
                for (;;) {
                    auto st = inspect();
                    if (!st || st->failure) co_return false;
                    if (st->local_end && driver_.output_drained()) co_return true;
                    if (!co_await driver_.wait_change(until)) co_return false;
                }
            }
            co_return true;
        }

        auto reply(Output& out, bool local) -> bool {
            Storage<http2::FieldView, 8> scratch(out.wire_count());
            auto fields = out.wire(scratch, [](std::string_view name, std::string_view value) {
                return http2::FieldView{name, value};
            });
            return respond(fields, local && out.body().empty());
        }

        auto finish_local(std::span<std::uint8_t const> body, Deadline until) -> capy::task<bool> {
            if (!body.empty()) co_return co_await send_raw_chunk(body, true, until);
            for (;;) {
                auto st = inspect();
                if (!st || st->failure) co_return false;
                if (st->local_end && driver_.output_drained()) co_return true;
                if (!co_await driver_.wait_change(until)) co_return false;
            }
        }

        auto read(std::span<std::uint8_t> out, Deadline until = {})
            -> capy::task<std::expected<std::size_t, std::string>> {
            if (out.empty()) co_return std::size_t{0};
            for (;;) {
                auto res = driver_.protocol().pull(ticket_, out);
                if (!res) co_return std::unexpected("HTTP/2 server pull failed");
                if (*res) {
                    driver_.wake();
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
                if (!co_await driver_.wait_change(until))
                    co_return std::unexpected("HTTP/2 server read closed");
            }
        }

        auto send(std::span<std::uint8_t const> in, Deadline until = {}) -> capy::task<bool> {
            if (in.empty()) co_return true;
            std::span<std::uint8_t const> wire = in;
            if (exchange_.writing()) {
                if (!exchange_.encode(in, encoded_)) { release(); co_return false; }
                wire = encoded_.bytes();
            }
            while (!wire.empty()) {
                auto chunk = wire.first(std::min<std::size_t>(wire.size(), 1024 * 1024));
                if (!co_await send_raw_chunk(chunk, false, until)) co_return false;
                wire = wire.subspan(chunk.size());
            }
            if (!encoded_.empty() && !exchange_.writing()) encoded_ = {};
            co_return true;
        }

        auto close_output(Deadline until = {}) -> capy::task<bool> {
            co_return co_await send_raw_chunk({}, true, until);
        }

        auto cancel() noexcept -> void { release(); }
    };
}
