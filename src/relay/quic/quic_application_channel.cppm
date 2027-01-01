export module relay.quic_application_channel;
import std;
import relay.quic_application_gateway;
import capy;
import corosio;

export namespace relay::quic_app {
    using StreamDeadline = std::optional<Clock::time_point>;
    enum class StreamError { canceled, timeout, reset, rejected, state, transport };
    struct StreamFailure { StreamError error = StreamError::state; std::uint64_t code{}; };

    // The driver owns the only byte queues. TCP relays borrow a stream
    // handle and the same wakeup event for client and listener traffic.
    class TcpChannel {
        Gateway& app_;
        capy::async_event& changed_;
        Handle stream_;
        StreamDeadline deadline_, response_deadline_;
        capy::async_mutex writer_;
        bool reading_{}, canceled_{};
        std::optional<StreamFailure> failure_;

        struct Guard {
            TcpChannel& owner;
            bool complete{};
            ~Guard() { if (!complete) owner.cancel(); }
        };
        struct Reader {
            bool& reading;
            ~Reader() { reading = false; }
        };
        struct Waiting {
            Gateway& app;
            Handle handle;
            ReadTarget target;
            Waiting(Gateway& app, Handle h, std::span<Byte> output) noexcept
                : app(app), handle(h), target{output} {
                app.request(handle)->reader = &target;
            }
            Waiting(Waiting const&) = delete;
            auto operator=(Waiting const&) -> Waiting& = delete;
            ~Waiting() {
                if (auto* stream = app.request(handle)) stream->reader = nullptr;
            }
        };
        static auto earlier(StreamDeadline a, StreamDeadline b) noexcept -> StreamDeadline {
            if (!a) return b;
            if (!b) return a;
            return std::min(*a, *b);
        }
        static auto expired(StreamDeadline deadline) noexcept -> bool {
            return deadline && Clock::now() >= *deadline;
        }
        auto fail(this TcpChannel& self, StreamFailure reason) noexcept -> bool {
            if (!self.failure_) self.failure_ = reason;
            self.cancel();
            return false;
        }
        auto interrupted(this TcpChannel& self, StreamDeadline deadline) noexcept -> bool {
            return self.fail({expired(deadline) ? StreamError::timeout : StreamError::canceled});
        }
        auto valid(this TcpChannel& self, StreamDeadline deadline, bool allow_closed = false) noexcept -> bool {
            if (self.canceled_) return false;
            if (expired(deadline)) return self.fail({StreamError::timeout});
            auto phase = self.app_.phase(self.stream_);
            if (!phase) return self.fail({StreamError::state});
            if (*phase == Phase::reset)
                return self.fail({StreamError::reset, self.app_.reset_code(self.stream_).value_or(0)});
            if (*phase == Phase::rejected) return self.fail({StreamError::rejected});
            if (allow_closed && *phase == Phase::closed) return true;
            if (self.app_.stopping()) return self.fail({StreamError::transport});
            return true;
        }
        auto wait(this TcpChannel& self, StreamDeadline deadline) -> capy::task<bool> {
            self.changed_.clear();
            auto operation = self.changed_.wait();
            auto [error] = deadline ? co_await corosio::timeout(std::move(operation), *deadline)
                                    : co_await std::move(operation);
            if (error) co_return self.interrupted(deadline);
            co_return true;
        }
    public:
        TcpChannel(Gateway& app, capy::async_event& changed, Handle stream, StreamDeadline deadline = {},
                   StreamDeadline response_deadline = {}) noexcept
            : app_(app), changed_(changed), stream_(stream), deadline_(deadline),
              response_deadline_(response_deadline) {}
        TcpChannel(TcpChannel const&) = delete;
        auto operator=(TcpChannel const&) -> TcpChannel& = delete;
        ~TcpChannel() { app_.abandon(stream_); }

        auto failure(this TcpChannel const& self) noexcept -> std::optional<StreamFailure> { return self.failure_; }
        auto cancel(this TcpChannel& self) noexcept -> void {
            if (std::exchange(self.canceled_, true)) return;
            if (!self.failure_) self.failure_ = StreamFailure{StreamError::canceled};
            if (!self.app_.reset(self.stream_)) self.changed_.set();
        }
        auto ready(this TcpChannel& self, StreamDeadline requested = {}) -> capy::task<bool> {
            Guard guard{self};
            auto deadline = earlier(self.deadline_, requested);
            while (self.valid(deadline)) {
                if (self.app_.phase(self.stream_) == Phase::ready) {
                    guard.complete = true;
                    co_return true;
                }
                if (!co_await self.wait(deadline)) break;
            }
            co_return false;
        }
        auto read(this TcpChannel& self, std::span<Byte> output, StreamDeadline requested = {})
            -> capy::task<std::expected<std::size_t, StreamFailure>> {
            if (std::exchange(self.reading_, true)) co_return std::unexpected(StreamFailure{StreamError::state});
            Guard guard{self};
            Reader reader{self.reading_};
            auto deadline = earlier(self.deadline_, requested);
            while (self.valid(deadline, true)) {
                if (self.response_deadline_ && self.app_.phase(self.stream_) == Phase::opening) {
                    auto until = earlier(deadline, self.response_deadline_);
                    if (!self.valid(until, true) || !co_await self.wait(until)) break;
                    continue;
                }
                auto result = self.app_.read(self.stream_, output);
                if (!result) {
                    self.fail({StreamError::state});
                    break;
                }
                if (result->size || result->eof || output.empty()) {
                    guard.complete = true;
                    co_return result->size;
                }
                Waiting waiting(self.app_, self.stream_, output);
                auto resumed = co_await self.wait(deadline);
                if (waiting.target.written) {
                    guard.complete = true;
                    co_return waiting.target.written;
                }
                if (!resumed) break;
            }
            co_return std::unexpected(self.failure_.value_or(StreamFailure{StreamError::canceled}));
        }
        auto send(this TcpChannel& self, Bytes input, StreamDeadline requested = {}) -> capy::task<bool> {
            Guard guard{self};
            auto deadline = earlier(self.deadline_, requested);
            auto operation = self.writer_.scoped_lock();
            auto [error, lock] = deadline ? co_await corosio::timeout(std::move(operation), *deadline)
                                          : co_await std::move(operation);
            if (error) co_return self.interrupted(deadline);
            for (;;) {
                if (!self.valid(deadline)) co_return false;
                if (input.empty()) break;
                auto n = self.app_.send(self.stream_, input, self.response_deadline_.has_value());
                if (!n) co_return self.fail({StreamError::state});
                input = input.subspan(*n);
                if (!input.empty() && !co_await self.wait(deadline)) co_return false;
            }
            guard.complete = true;
            co_return true;
        }
        auto close_output(this TcpChannel& self, StreamDeadline requested = {}) -> capy::task<bool> {
            Guard guard{self};
            auto deadline = earlier(self.deadline_, requested);
            auto operation = self.writer_.scoped_lock();
            auto [error, lock] = deadline ? co_await corosio::timeout(std::move(operation), *deadline)
                                          : co_await std::move(operation);
            if (error) co_return self.interrupted(deadline);
            if (!self.valid(deadline)) co_return false;
            if (!self.app_.close_output(self.stream_, self.response_deadline_.has_value()))
                co_return self.fail({StreamError::state});
            while (self.valid(deadline)) {
                if (self.app_.fin_accepted(self.stream_)) {
                    guard.complete = true;
                    co_return true;
                }
                if (self.app_.output_stopped(self.stream_)) co_return self.fail({StreamError::reset});
                if (!co_await self.wait(deadline)) break;
            }
            co_return false;
        }
    };
}
