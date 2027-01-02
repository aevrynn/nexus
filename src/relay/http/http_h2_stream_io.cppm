module relay:http_h2_stream_io;
import std;
import http2.client_types;
import http2.server_streams;
import http2.driver;
import capy;
import corosio;
import functional;
import :relay_pool;
import :session_interface;

namespace relay::http_stream {
    using H2Deadline = http2::detail::DriverDeadline;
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
        template<class Driver>
        static auto after_write(Driver& driver) noexcept -> void { driver.protocol().written(); }
    };

    template<class Lower>
    using H2ServerDriver = http2::detail::Driver<Lower, http2::ServerStreams, H2ServerDriverPolicy>;

    // The lower reader and writer remain concrete. Type erasure here shares
    // the accept, stop and drain coroutine across listener carriers.
    class H2ServerDispatch {
        struct Ops {
            capy::task<capy::results<>> (*run)(void*);
            std::optional<http2::StreamTicket> (*accept)(void*) noexcept;
            http2::detail::DriverWait (*wait)(void*);
            void (*release)(void*, http2::StreamTicket) noexcept;
            void (*cancel)(void*) noexcept;
        };
        template<class Driver>
        static constexpr Ops ops{
            [](void* p) { return static_cast<Driver*>(p)->run(); },
            [](void* p) noexcept { return static_cast<Driver*>(p)->protocol().accept(); },
            [](void* p) { return static_cast<Driver*>(p)->wait_change(); },
            [](void* p, http2::StreamTicket ticket) noexcept {
                auto& driver = *static_cast<Driver*>(p);
                driver.protocol().release(ticket, true);
                driver.wake();
            },
            [](void* p) noexcept { static_cast<Driver*>(p)->cancel(); },
        };
        void* context_;
        Ops const* ops_;

    public:
        template<class Lower>
        explicit H2ServerDispatch(H2ServerDriver<Lower>& driver) noexcept
            : context_(&driver), ops_(&ops<H2ServerDriver<Lower>>) {}
        auto run() const { return ops_->run(context_); }
        auto accept() const noexcept { return ops_->accept(context_); }
        auto wait() const { return ops_->wait(context_); }
        auto release(http2::StreamTicket ticket) const noexcept -> void { ops_->release(context_, ticket); }
        auto cancel() const noexcept -> void { ops_->cancel(context_); }
    };

    inline auto drive_server(Session& session, corosio::io_context& context, H2ServerDispatch driver,
        functional::function_ref<capy::task<>(http2::StreamTicket)> spawn) -> capy::task<> {
        std::stop_callback stop(session.stop.get_token(), [&]() noexcept { driver.cancel(); });
        if (session.closed) co_return;
        session.relaying = true;
        StreamTasks tasks;
        auto run = [&]() -> capy::task<capy::results<>> {
            struct Close { Session& session; ~Close() { session.close(); } } close{session};
            co_return co_await driver.run();
        };
        auto accept = [&]() -> capy::task<capy::results<>> {
            while (!session.closed) {
                if (auto ticket = driver.accept()) {
                    try { tasks.start(context, spawn(*ticket), session.stop.get_token()); }
                    catch (...) { driver.release(*ticket); }
                } else if (!co_await driver.wait()) break;
            }
            co_return capy::results<>{};
        };
        try { (void)co_await capy::when_all(run(), accept()); }
        catch (...) { driver.cancel(); }
        session.close();
        driver.cancel();
        if (tasks.active()) co_await tasks.drain();
    }

    // Owns one accepted HTTP/2 stream ticket. A borrowed DATA chunk remains
    // valid until nghttp2 consumes it or the ticket is reset.
    template<class Lower>
    class H2ServerStreamIo {
        H2ServerDriver<Lower>& driver_;
        http2::StreamTicket ticket_;
        bool responded_ = false;
        bool released_ = false;

    public:
        H2ServerStreamIo(H2ServerDriver<Lower>& driver, http2::StreamTicket ticket) noexcept
            : driver_(driver), ticket_(ticket) {}
        ~H2ServerStreamIo() { release(); }
        H2ServerStreamIo(H2ServerStreamIo const&) = delete;
        auto operator=(H2ServerStreamIo const&) -> H2ServerStreamIo& = delete;

        auto release() noexcept -> void {
            if (std::exchange(released_, true)) return;
            auto state = driver_.protocol().inspect(ticket_);
            bool reset = !state || !state->local_end || !state->remote_end;
            driver_.protocol().release(ticket_, reset);
            driver_.wake();
        }

        auto inspect() noexcept { return driver_.protocol().inspect(ticket_); }

        auto wait(H2Deadline until = {}) { return driver_.wait_change(until); }

        auto respond(std::span<http2::FieldView const> fields, bool end_stream) -> bool {
            if (!driver_.protocol().respond(ticket_, fields, end_stream)) return false;
            responded_ = true;
            driver_.wake();
            return true;
        }

        auto send_raw_chunk(std::span<std::uint8_t const> bytes, bool end_stream, H2Deadline until = {}) {
            return send_borrowed({bytes, end_stream}, until);
        }

        auto send_borrowed(http2::BodyView data, H2Deadline until, bool await_flush = false) -> capy::task<bool> {
            if (!responded_) co_return false;
            for (;;) {
                auto res = driver_.protocol().provide_borrowed(ticket_, data);
                if (!res) co_return false;
                if (*res) break;
                if (!co_await driver_.wait_change(until)) co_return false;
            }
            struct BorrowGuard {
                H2ServerStreamIo& self;
                bool consumed = false;
                ~BorrowGuard() { if (!consumed) self.cancel(); }
            } guard{*this};
            driver_.wake();
            for (;;) {
                auto sent = driver_.protocol().tx_consumed(ticket_);
                if (!sent) co_return false;
                if (*sent) { guard.consumed = true; break; }
                if (!co_await driver_.wait_change(until)) co_return false;
            }
            if (data.end_stream) co_return co_await wait_sent(until);
            if (await_flush) {
                while (!driver_.protocol().writes_flushed(ticket_)) {
                    auto state = inspect();
                    if (!state || state->failure || !co_await driver_.wait_change(until)) co_return false;
                }
            }
            co_return true;
        }

        auto wait_sent(H2Deadline until = {}) -> capy::task<bool> {
            for (;;) {
                auto state = inspect();
                if (!state || state->failure) co_return false;
                if (state->local_end && driver_.protocol().writes_flushed(ticket_)) co_return true;
                if (!co_await driver_.wait_change(until)) co_return false;
            }
        }

        auto peek() noexcept { return driver_.protocol().peek_segments(ticket_); }

        auto consume(std::size_t bytes) noexcept -> bool {
            if (!driver_.protocol().consume(ticket_, bytes)) return false;
            if (bytes) driver_.wake();
            return true;
        }

        auto finish(std::span<http2::FieldView const> fields) noexcept -> bool {
            if (!driver_.protocol().finish_with_trailers(ticket_, fields)) return false;
            driver_.wake();
            return true;
        }

        auto pull(std::span<std::uint8_t> out) noexcept {
            auto data = driver_.protocol().pull(ticket_, out);
            if (data && *data && **data) driver_.wake();
            return data;
        }

        auto close_output(H2Deadline until = {}) -> capy::task<bool> {
            co_return co_await send_raw_chunk({}, true, until);
        }

        auto cancel() noexcept -> void {
            if (std::exchange(released_, true)) return;
            driver_.protocol().release(ticket_, true);
            driver_.wake();
        }
    };
}
