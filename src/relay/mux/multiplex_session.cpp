module;
#include "../../../include/nexus/protocol_multiplex.h"

module relay;
import std;
import capy;
import corosio;
import utility;
import relay.plugin;
import :multiplex_session;

namespace relay::multiplex {
    namespace {
        using Millis = std::chrono::milliseconds;

        auto timestamp(Time time) noexcept -> Index {
            return static_cast<Index>(std::chrono::duration_cast<Millis>(time.time_since_epoch()).count());
        }

        auto expired(Deadline until) noexcept -> bool { return until && Clock::now() >= *until; }
        struct Shutdown {
            Connection& connection;
            ~Shutdown() { connection.cancel(); }
        };
    }

    auto Connection::cancel(this Connection& self) noexcept -> void {
        if (std::exchange(self.stopped_, true)) return;
        self.stream_.cancel();
        self.changed_.set();
        self.space_.set();
        self.wake_.set();
    }

    auto Connection::progress(this Connection& self, bool notify) -> bool {
        if (self.stopped_) return false;
        auto& state = self.view_;
        auto timer = state.wake_ms;
        auto writing = state.length != 0;
        auto committed = state.committed;
        auto now = timestamp(Clock::now());
        if (self.api_.poll(self.state_.get(), now, &state) != NX_READY ||
            (state.length && !state.wire) || state.length > PTRDIFF_MAX ||
            state.committed < committed || (state.wake_ms != UINT64_MAX && state.wake_ms <= now)) {
            self.cancel();
            return false;
        }
        if ((!writing && state.length) || timer != state.wake_ms) self.wake_.set();
        if (notify) self.changed_.set();
        return true;
    }

    auto Connection::wait(this Connection& self, capy::async_event& event, Deadline deadline) -> capy::task<bool> {
        auto operation = event.wait();
        auto [ec] = deadline ? co_await corosio::timeout(std::move(operation), *deadline)
                             : co_await std::move(operation);
        co_return !ec && !self.stopped_ && !expired(deadline);
    }

    auto Connection::handshake_input(this Connection& self, Bytes& input) -> bool {
        std::size_t used = 0;
        auto rc = self.api_.feed(self.state_.get(), input.data(), input.size(), &used);
        if (used > input.size() || (rc == NX_MORE && !used) ||
            (rc != NX_READY && rc != NX_MORE && rc != NX_WAIT) ||
            (rc == NX_READY && used != input.size())) return false;
        input = input.subspan(used);
        return self.progress(false) && (rc != NX_WAIT || self.view_.length);
    }

    auto Connection::start(this Connection& self, Time deadline, Bytes initial) -> capy::task<bool> {
        if (self.stopped_ || !self.state_ || !self.progress(false)) co_return false;
        std::array<std::uint8_t, 4096> input;
        utility::scope_exit wipe{[&]() noexcept { utility::secure_zero(input.data(), input.size()); }};
        Bytes pending = initial;
        while (!self.stopped_ && Clock::now() < deadline) {
            auto const& v = self.view_;
            if (v.length) {
                if (!co_await self.stream_.send({v.wire, v.length}, deadline) || self.stopped_ ||
                    self.api_.commit(self.state_.get()) != NX_READY || !self.progress(false)) co_return false;
                continue;
            }
            if (v.flags & NX_MULTIPLEX_READY) {
                if (!pending.empty()) self.initial_.assign(pending.begin(), pending.end());
                co_return true;
            }
            if (pending.empty()) {
                auto n = co_await self.stream_.read(input, deadline);
                if (!n || !*n || *n > input.size() || self.stopped_) co_return false;
                pending = Bytes(input).first(*n);
            }
            if (!self.handshake_input(pending)) co_return false;
        }
        co_return false;
    }

    auto Connection::receive(this Connection& self) -> capy::task<capy::results<>> {
        Shutdown close{self};
        std::array<std::uint8_t, 4096> local;
        DirectBufferPool::Lease storage;
        Bytes pending = self.initial_;
        while (!self.stopped_) {
            if (pending.empty() && !self.blocked_) {
                if (!self.initial_.empty()) std::vector<std::uint8_t>{}.swap(self.initial_);
                Bytes buffer = local;
                if ((self.view_.flags & NX_MULTIPLEX_RECEIVING) && self.buffers_) {
                    if (!storage) storage = self.buffers_->try_acquire();
                    if (storage) buffer = {storage.data(), storage.size()};
                } else storage.reset();
                auto n = co_await self.stream_.read(buffer, {});
                if (!n || !*n || *n > buffer.size() || self.stopped_) break;
                pending = buffer.first(*n);
            }
            std::size_t used = 0;
            auto rc = self.api_.feed(self.state_.get(), pending.data(), pending.size(), &used);
            if (used > pending.size() || (rc == NX_READY && used != pending.size()) ||
                (rc == NX_MORE && !used) || (rc != NX_WAIT && rc != NX_READY && rc != NX_MORE)) break;
            pending = pending.subspan(used);
            self.blocked_ = rc == NX_WAIT;
            if (self.blocked_) self.space_.clear();
            if (!self.progress()) break;
            if (self.blocked_ && !co_await self.wait(self.space_, {})) break;
        }
        co_return capy::results<>{};
    }

    auto Connection::transmit(this Connection& self) -> capy::task<capy::results<>> {
        Shutdown close{self};
        auto const& v = self.view_;
        while (!self.stopped_) {
            if (!v.length) {
                self.wake_.clear();
                auto operation = self.wake_.wait();
                if (v.wake_ms == UINT64_MAX) {
                    auto [ec] = co_await std::move(operation);
                    if (ec) break;
                } else {
                    auto until = Time(Millis(std::min(v.wake_ms, timestamp(Time::max()))));
                    auto [ec] = co_await corosio::timeout(std::move(operation), until);
                    if (ec && (!capy::is_timeout(ec) || !self.progress())) break;
                }
                continue;
            }
            Deadline deadline;
            if (!(v.flags & NX_MULTIPLEX_DATA)) deadline = Clock::now() + Millis(self.limits_.write_timeout_ms);
            if (v.wake_ms != UINT64_MAX && (!deadline || v.wake_ms < timestamp(*deadline)))
                deadline = Time(Millis(std::min(v.wake_ms, timestamp(Time::max()))));
            if (!co_await self.stream_.send({v.wire, v.length}, deadline) || self.stopped_) break;
            if (self.api_.commit(self.state_.get()) != NX_READY || !self.progress()) break;
            self.resume();
        }
        co_return capy::results<>{};
    }

    auto Connection::run(this Connection& self) -> capy::task<capy::results<>> {
        (void)co_await capy::when_all(self.receive(), self.transmit());
        co_return capy::results<>{};
    }

    auto Connection::accept(this Connection& self) -> capy::task<std::optional<Index>> {
        while (!self.stopped_) {
            if (self.view_.flags & NX_MULTIPLEX_ACCEPT) {
                Index id = 0;
                if (self.api_.accept(self.state_.get(), &id) != NX_READY || !id || !self.progress(false)) {
                    self.cancel();
                    break;
                }
                co_return id;
            }
            self.changed_.clear();
            if (!co_await self.wait(self.changed_, {})) break;
        }
        co_return std::nullopt;
    }

    Channel::~Channel() {
        if (!id_) return;
        cancel();
        parent_.api_.release(parent_.state_.get(), id_);
        parent_.resume();
        parent_.progress();
    }

    auto Channel::cancel(this Channel& self) noexcept -> void {
        if (std::exchange(self.cancelled_, true)) return;
        auto& p = self.parent_;
        if (self.id_) p.api_.cancel(p.state_.get(), self.id_);
        p.resume();
        p.progress();
    }

    auto Channel::waiting(this Channel& self, Deadline until) -> capy::task<bool> {
        if (self.stopped() || expired(until)) co_return false;
        auto& p = self.parent_;
        p.changed_.clear();
        co_return co_await p.wait(p.changed_, until) && !self.cancelled_;
    }

    auto Channel::flushed(this Channel& self, Index ticket, Deadline until) -> capy::task<bool> {
        auto& p = self.parent_;
        if (!p.progress(false)) co_return false;
        if (ticket && nx_multiplex_has_flush(&p.api_)) {
            for (;;) {
                auto result = p.api_.flushed(p.state_.get(), ticket);
                if (result == NX_READY) break;
                if (result != NX_WAIT || !co_await self.waiting(until)) co_return false;
            }
        } else {
            while (ticket > p.view_.committed) {
                if (!co_await self.waiting(until)) co_return false;
            }
        }
        co_return !self.stopped();
    }

    auto Channel::open(this Channel& self, Target const& target, Time deadline) -> capy::task<bool> {
        auto& p = self.parent_;
        while (!self.stopped() && Clock::now() < deadline) {
            Index ticket = 0;
            auto rc = p.api_.open(p.state_.get(), &target, timestamp(deadline), &self.id_, &ticket);
            if (rc == NX_READY) co_return self.id_ && co_await self.flushed(ticket, deadline);
            if (!p.progress(false) || rc != NX_WAIT || !co_await self.waiting(deadline)) break;
        }
        co_return false;
    }

    auto Channel::target(this Channel& self, Time deadline) -> capy::task<std::optional<Target>> {
        auto& p = self.parent_;
        while (!self.stopped() && Clock::now() < deadline) {
            Target d{};
            auto rc = p.api_.target(p.state_.get(), self.id_, &d);
            p.resume();
            if (rc == NX_READY) co_return d;
            if (rc != NX_WAIT || !co_await self.waiting(deadline)) break;
        }
        co_return std::nullopt;
    }

    auto Channel::result(this Channel& self, bool connected, Time deadline) -> capy::task<bool> {
        auto& p = self.parent_;
        while (!self.stopped() && Clock::now() < deadline) {
            Index ticket = 0;
            auto rc = p.api_.result(p.state_.get(), self.id_, connected, &ticket);
            if (rc == NX_READY) co_return co_await self.flushed(ticket, deadline);
            if (rc != NX_WAIT || !p.progress(false) || !co_await self.waiting(deadline)) break;
        }
        co_return false;
    }

    auto Channel::wait_closed(this Channel& self) -> capy::task<bool> {
        while (!self.closed() && co_await self.waiting({})) {}
        co_return self.closed();
    }

    auto Channel::read(this Channel& self, Bytes output, Deadline deadline) -> Read {
        auto& p = self.parent_;
        if (!deadline && p.limits_.channel_timeout_ms)
            deadline = Clock::now() + Millis(p.limits_.channel_timeout_ms);
        auto& api = p.api_;
        auto* state = p.state_.get();
        nx_multiplex_reader reader{output.data(), output.size(), 0};
        bool armed = false;
        utility::scope_exit detach{[&]() noexcept {
            if (armed && api.attach(state, self.id_, nullptr) != NX_READY) p.cancel();
        }};
        while (!self.cancelled_) {
            std::size_t n = 0;
            auto rc = api.read(state, self.id_, output.data(), output.size(), &n);
            if (rc == NX_READY) {
                if (n > output.size()) co_return std::unexpected(Error::protocol);
                p.resume();
                if (!p.stopped_) p.progress(false);
                co_return n;
            }
            if (rc != NX_WAIT || self.stopped()) break;
            if (!armed && api.attach) {
                if (api.attach(state, self.id_, &reader) != NX_READY) break;
                armed = true;
            }
            auto ok = co_await self.waiting(deadline);
            // Detach before consuming the queue. Returning queue space can
            // wake the parent reader and must never overwrite this result.
            if (std::exchange(armed, false) && api.attach(state, self.id_, nullptr) != NX_READY) {
                p.cancel();
                co_return std::unexpected(Error::protocol);
            }
            if (reader.filled > output.size()) co_return std::unexpected(Error::protocol);
            if (reader.filled) co_return reader.filled;
            if (!ok && !p.stopped_) break;
        }
        co_return std::unexpected(expired(deadline) ? Error::timeout : Error::closed);
    }

    auto Channel::send(this Channel& self, Input input, Deadline deadline) -> capy::task<bool> {
        auto& p = self.parent_;
        if (!deadline && p.limits_.channel_timeout_ms)
            deadline = Clock::now() + Millis(p.limits_.channel_timeout_ms);
        while (!input.empty() && !self.stopped() && !expired(deadline)) {
            Index ticket = 0;
            std::size_t used = 0;
            auto rc = p.api_.write(p.state_.get(), self.id_, input.data(), input.size(), &used, &ticket);
            if (rc == NX_WAIT && !used) {
                if (!p.progress(false) || !co_await self.waiting(deadline)) co_return false;
                continue;
            }
            if (rc != NX_READY || !used || used > input.size() || !co_await self.flushed(ticket, deadline))
                co_return false;
            input = input.subspan(used);
        }
        co_return input.empty() && !self.stopped();
    }

    auto Channel::close_output(this Channel& self, Deadline deadline) -> capy::task<bool> {
        auto& p = self.parent_;
        if (!deadline) deadline = Clock::now() + Millis(p.limits_.write_timeout_ms);
        while (!self.stopped() && !expired(deadline)) {
            Index ticket = 0;
            auto rc = p.api_.finish(p.state_.get(), self.id_, &ticket);
            if (rc == NX_READY) {
                p.changed_.set();
                co_return co_await self.flushed(ticket, deadline);
            }
            if (rc != NX_WAIT || !p.progress(false) || !co_await self.waiting(deadline)) break;
        }
        co_return false;
    }
}
