export module tls.byte_stream;
import std;
import tls.corosio_application;
import tls.application_io;
import tls.ktls;
import capy;
import corosio;
import net.unified_stream;
import net.socket_stream;

export namespace tls::detail {
    enum class ByteStreamError { state,io,protocol,timeout };

    // Keep the lock operation inside the caller's frame. All transports use
    // the same cancellation and deadline machinery for a contended writer.
    class WriterLock {
        using Plain=capy::async_mutex::lock_guard_awaiter;
        using Timed=decltype(corosio::timeout(std::declval<Plain>(),std::chrono::steady_clock::time_point{}));
        using Result=capy::results<capy::async_mutex::lock_guard>;
        std::variant<Result,Plain,Timed> operation_;
    public:
        WriterLock(capy::async_mutex& writer,ApplicationDeadline deadline);
        WriterLock(WriterLock&&) noexcept;
        ~WriterLock();
        auto await_ready() -> bool;
        auto await_suspend(std::coroutine_handle<> h,capy::await_context const* ctx) -> std::coroutine_handle<>;
        auto await_resume() -> Result;
    };

    // One reader and one serialized writer per authenticated TLS connection.
    // No proxy protocol is known here. The owner cancels and drains before
    // destroying this object or any borrowed prefetched plaintext.
    template<class Socket>
    class ByteStream {
        ApplicationConnection<Socket>& connection_;
        ApplicationStreamReader<Socket> reader_;
        capy::async_mutex writer_;
        std::span<std::uint8_t const> prefetched_;
        std::unique_ptr<DetachedStreamInput> suffix_;
        bool failed_=false,reading_=false,eof_=false,released_read_=false;
        bool raw_input_ = false, raw_output_ = false;
        inline auto fail(ByteStreamError error) -> std::unexpected<ByteStreamError> {
            failed_=true; connection_.cancel(); return std::unexpected(error);
        }
    public:
        inline explicit ByteStream(ApplicationConnection<Socket>& connection) : connection_(connection),reader_(connection) {}
        ByteStream(ByteStream const&)=delete;
        auto operator=(ByteStream const&) -> ByteStream& = delete;
        inline auto prepend(std::span<std::uint8_t const> plaintext) noexcept -> bool {
            if (reading_ || failed_ || raw_input_ || released_read_ || !prefetched_.empty()) return false;
            prefetched_=plaintext; return true;
        }
        inline auto prepend_owned(std::vector<std::uint8_t>&& plaintext) -> bool {
            if (reading_ || failed_ || raw_input_ || released_read_ || !prefetched_.empty()) return false;
            return reader_.prepend_owned(std::move(plaintext));
        }
        // Explicitly hand out the sole read direction. Repeated inspection is
        // allowed while it is idle. The serialized write direction remains.
        inline auto release_reader() noexcept -> ApplicationStreamReader<Socket>* {
            if (reading_ || failed_ || !prefetched_.empty() || !reader_.idle()) return nullptr;
            released_read_=true; return &reader_;
        }
        // A protocol may finish the TLS record layer independently in each
        // direction. Deliver the decrypted tail before transport read-ahead.
        [[nodiscard]] auto detach_input(this ByteStream& self) -> bool {
            if (self.failed_ || self.reading_ || self.released_read_ || self.raw_input_ || self.eof_ ||
                !self.prefetched_.empty() || self.ktls_active()) return false;
            auto remaining = self.reader_.detach_input();
            if (!remaining) return false;
            if (!remaining->plaintext.empty() || !remaining->transport.empty()) {
                self.suffix_ = std::make_unique<DetachedStreamInput>(std::move(*remaining));
                self.prefetched_ = self.suffix_->plaintext;
            }
            self.raw_input_ = true;
            return true;
        }
        auto detach_output(this ByteStream& self, ApplicationDeadline deadline = {}) -> capy::task<bool> {
            auto [error, lock] = co_await WriterLock(self.writer_, deadline);
            if (error || self.failed_ || self.raw_output_ || self.ktls_active()) co_return false;
            while (self.connection_.pending_output())
                if (!co_await self.connection_.flush(deadline) || self.failed_) co_return false;
            self.raw_output_ = self.connection_.detach_output();
            co_return self.raw_output_;
        }
        inline auto cancel() noexcept -> void { failed_=true; connection_.cancel(); }
        [[nodiscard]] inline auto ktls_active() const noexcept -> bool { return connection_.ktls_active(); }
        inline auto try_enable_ktls(ApplicationRole role = ApplicationRole::client) noexcept -> bool {
#ifdef NEXUS_ENABLE_KTLS
            if (reading_ || failed_ || raw_input_ || released_read_ || !prefetched_.empty() || reader_.pending_plaintext())
                return false;
            return connection_.try_enable_ktls(role) == KtlsStatus::ok;
#else
            (void)role;
            return false;
#endif
        }
        auto read(std::span<std::uint8_t> output,ApplicationDeadline deadline={},ReadTimeoutPolicy policy=ReadTimeoutPolicy::cancel_connection)
            -> capy::task<std::expected<std::size_t,ByteStreamError>> {
            if (failed_ || reading_ || released_read_) co_return std::unexpected(ByteStreamError::state);
            if (output.empty() || eof_) co_return 0;
            if (raw_input_ && prefetched_.empty() && suffix_) {
                if (suffix_->transport.empty()) suffix_.reset();
                else {
                    suffix_->plaintext = std::move(suffix_->transport);
                    suffix_->transport.clear();
                    prefetched_ = suffix_->plaintext;
                }
            }
            if (!prefetched_.empty()) {
                auto size=std::min(output.size(),prefetched_.size());
                std::copy_n(prefetched_.begin(),size,output.begin()); prefetched_=prefetched_.subspan(size); co_return size;
            }
            reading_=true;
            struct Guard { bool& reading; ~Guard() { reading=false; } } guard{reading_};
            if (raw_input_) {
                net::SocketByteStream<Socket> raw(connection_.transport());
                auto preserve = policy == ReadTimeoutPolicy::preserve_connection;
                auto n = co_await raw.read(output, deadline, preserve);
                if (!n && preserve && n.error() == std::errc::timed_out && !failed_)
                    co_return std::unexpected(ByteStreamError::timeout);
                if (!n || failed_) co_return fail(ByteStreamError::io);
                eof_ = *n == 0;
                co_return *n;
            }
            for (;;) {
                auto result=co_await reader_.read_some(output,deadline,policy);
                if(!result && policy==ReadTimeoutPolicy::preserve_connection && result.error()==AsyncApplicationError::timeout && !failed_)
                    co_return std::unexpected(ByteStreamError::timeout);
                if (!result || failed_) co_return fail(ByteStreamError::io);
                if (result->kind==AsyncStreamReadKind::data) co_return result->size;
                if (result->kind==AsyncStreamReadKind::eof || (result->event && result->event->kind==ApplicationEventKind::close_notify)) {
                    eof_=true; co_return 0;
                }
                if (result->event && (result->event->kind==ApplicationEventKind::fatal_alert || result->event->kind==ApplicationEventKind::user_canceled))
                    co_return fail(ByteStreamError::protocol);
                if (result->kind==AsyncStreamReadKind::backpressure || (result->event && result->event->kind==ApplicationEventKind::key_update_requested)) {
                    auto [error,lock]=co_await WriterLock(writer_,deadline);
                    if (error || failed_ || raw_output_ || !co_await connection_.flush(deadline)) co_return fail(ByteStreamError::io);
                }
            }
        }
        auto send(std::span<std::uint8_t const> input,ApplicationDeadline deadline={}) -> capy::task<bool> {
            auto [error,lock]=co_await WriterLock(writer_,deadline);
            if (error || failed_) co_return false;
            if (raw_output_) {
                net::SocketByteStream<Socket> raw(connection_.transport());
                co_return co_await raw.send(input, deadline);
            }
            while (connection_.pending_output()) {
                if (!co_await connection_.flush(deadline) || failed_) { (void)fail(ByteStreamError::io); co_return false; }
            }
            auto sent=co_await connection_.send_all(input,deadline);
            if (!sent || failed_) { (void)fail(ByteStreamError::io); co_return false; }
            co_return true;
        }
        auto key_update(bool request,ApplicationDeadline deadline={}) -> capy::task<bool> {
            auto [error,lock]=co_await WriterLock(writer_,deadline);
            if (error || failed_) co_return false;
            if (raw_output_) co_return false;
            while (connection_.pending_output()) {
                if (!co_await connection_.flush(deadline) || failed_) { (void)fail(ByteStreamError::io); co_return false; }
            }
            auto updated=co_await connection_.key_update(request,deadline);
            if (!updated || failed_) { (void)fail(ByteStreamError::io); co_return false; }
            co_return true;
        }
        auto close_output(ApplicationDeadline deadline={}) -> capy::task<bool> {
            auto [error,lock]=co_await WriterLock(writer_,deadline);
            if (error || failed_) co_return false;
            if (raw_output_) {
                net::SocketByteStream<Socket> raw(connection_.transport());
                co_return co_await raw.close_output(deadline);
            }
            while (connection_.pending_output()) {
                if (!co_await connection_.flush(deadline) || failed_) { (void)fail(ByteStreamError::io); co_return false; }
            }
            auto closed=co_await connection_.close_notify(deadline);
            if (!closed || failed_) { (void)fail(ByteStreamError::io); co_return false; }
            co_return true;
        }
    };
}

// Keep one set of coroutine resume/destroy functions per concrete transport.
template class tls::detail::ByteStream<corosio::tcp_socket>;
template class tls::detail::ByteStream<net::UnifiedStreamSocket>;
template class tls::detail::ByteStream<tls::detail::FastOpenSocket>;

module :private;

namespace tls::detail {
    WriterLock::WriterLock(capy::async_mutex& writer,ApplicationDeadline deadline)
        : operation_(std::in_place_type<Plain>,writer.scoped_lock()) {
        if (!deadline) return;
        auto& op=std::get<Plain>(operation_);
        // Capy acquires the uncontended lock in await_ready. Keep its guard
        // immediately and avoid constructing a timeout (and its stop source).
        if (op.await_ready()) operation_.emplace<Result>(op.await_resume());
        else operation_.emplace<Timed>(corosio::timeout(std::move(op),*deadline));
    }
    WriterLock::WriterLock(WriterLock&&) noexcept=default;
    WriterLock::~WriterLock()=default;

    auto WriterLock::await_ready() -> bool {
        if (auto* plain=std::get_if<Plain>(&operation_)) return plain->await_ready();
        if (auto* timed=std::get_if<Timed>(&operation_)) return timed->await_ready();
        return true;
    }

    auto WriterLock::await_suspend(std::coroutine_handle<> h,capy::await_context const* ctx) -> std::coroutine_handle<> {
        if (auto* plain=std::get_if<Plain>(&operation_)) return plain->await_suspend(h,ctx);
        return std::get<Timed>(operation_).await_suspend(h,ctx);
    }

    auto WriterLock::await_resume() -> Result {
        if (auto* plain=std::get_if<Plain>(&operation_)) return plain->await_resume();
        if (auto* timed=std::get_if<Timed>(&operation_)) return timed->await_resume();
        return std::move(std::get<Result>(operation_));
    }
}
