module;
#include <cerrno>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>

module relay;
import std;
import capy;
import corosio;

namespace relay {
    namespace {
        auto close_pipe(SplicePipePool::Pipe& pipe) noexcept -> void {
            if (pipe.fd[0] >= 0) ::close(pipe.fd[0]);
            if (pipe.fd[1] >= 0) ::close(pipe.fd[1]);
            pipe.fd[0] = -1;
            pipe.fd[1] = -1;
        }

        auto create_splice_pipe() noexcept -> SplicePipePool::Pipe {
            SplicePipePool::Pipe pipe;
            if (::pipe2(pipe.fd, O_CLOEXEC | O_NONBLOCK) < 0) return {};
#ifdef F_SETPIPE_SZ
            int sized = ::fcntl(pipe.fd[1], F_SETPIPE_SZ, static_cast<int>(SplicePipePool::kTargetPipeSize));
            if (sized <= 0) sized = ::fcntl(pipe.fd[1], F_SETPIPE_SZ, static_cast<int>(SplicePipePool::kFallbackPipeSize));
            if (sized > 0) {
                pipe.capacity = static_cast<std::size_t>(sized);
            } else {
#ifdef F_GETPIPE_SZ
                int current = ::fcntl(pipe.fd[1], F_GETPIPE_SZ);
                if (current > 0) pipe.capacity = static_cast<std::size_t>(current);
#endif
            }
#endif
            return pipe;
        }

        // Per-thread fallback pool when a session has no Server-owned SplicePipePool;
        // RAII destructor closes every cached pipe fd on thread exit (zero FD leaks).
        class ThreadPipePool {
            struct Entry {
                SplicePipePool::Pipe pipe;
                Clock::time_point idle_since{};
            };
            std::vector<Entry> free_;
        public:
            static constexpr std::size_t kMaxCached = 16;
            static auto reclaim(void* p) noexcept -> void { static_cast<ThreadPipePool*>(p)->clear(); }
            ThreadPipePool() noexcept { platform::register_thread_reclaim_hook(&reclaim, this); }
            ~ThreadPipePool() { platform::unregister_thread_reclaim_hook(&reclaim, this); clear(); }

            auto acquire() noexcept -> SplicePipePool::Pipe {
                if (!free_.empty()) {
                    auto pipe = free_.back().pipe;
                    free_.pop_back();
                    return pipe;
                }
                return create_splice_pipe();
            }

            auto release(SplicePipePool::Pipe pipe, bool clean, std::size_t max_cached,
                Clock::time_point now) noexcept -> void {
                if (!pipe.valid()) return;
                auto const cap = std::min(max_cached, kMaxCached);
                if (clean && free_.size() < cap) {
                    try {
                        free_.push_back({pipe, now});
                        return;
                    } catch (...) {}
                }
                close_pipe(pipe);
            }

            auto reap(Clock::time_point now) noexcept -> void {
                if (free_.empty()) return;
                std::erase_if(free_, [now](Entry& entry) {
                    if (now - entry.idle_since >= SplicePipePool::kIdleTtl) {
                        close_pipe(entry.pipe);
                        return true;
                    }
                    return false;
                });
            }

            auto clear() noexcept -> void {
                for (auto& entry : free_) close_pipe(entry.pipe);
                free_.clear();
            }
        };

        auto thread_pipe_pool() noexcept -> ThreadPipePool& {
            thread_local ThreadPipePool pool;
            return pool;
        }

        class PipeLease {
            SplicePipePool* pool_ = nullptr;
            SplicePipePool::Pipe pipe_{};
            std::size_t const* in_pipe_ = nullptr;
            std::size_t max_cached_ = 0;
            bool dirty_ = false;
        public:
            PipeLease(SplicePipePool* pool, SplicePipePool::Pipe pipe,
                std::size_t const& in_pipe, std::size_t max_cached) noexcept
                : pool_(pool), pipe_(pipe), in_pipe_(&in_pipe), max_cached_(max_cached) {}
            PipeLease(PipeLease const&) = delete;
            auto operator=(PipeLease const&) -> PipeLease& = delete;
            ~PipeLease() {
                if (!pipe_.valid()) return;
                // Strictly return to pool only when zero bytes remain unread AND
                // neither pipe end encountered any error or unexpected state.
                bool const clean = (in_pipe_ && *in_pipe_ == 0 && !dirty_);
                auto pipe = std::exchange(pipe_, SplicePipePool::Pipe{});
                if (pool_) pool_->release(pipe, clean, max_cached_, Clock::now());
                else thread_pipe_pool().release(pipe, clean, max_cached_, Clock::now());
            }
            [[nodiscard]] auto pipe() const noexcept -> SplicePipePool::Pipe const& { return pipe_; }
            auto mark_dirty() noexcept -> void { dirty_ = true; }
        };

        auto splice_unavailable(int error) noexcept -> bool {
            return error == EINVAL || error == ENOSYS || error == EOPNOTSUPP ||
                error == EPERM || error == EACCES;
        }

        // Preserve bytes already removed from TCP when splice is unavailable.
        auto drain_splice_pipe(SplicePipePool::Pipe const& pipe, io::tcp_socket& output,
            Session& session, bool upstream, std::size_t& remaining) -> capy::task<bool> {
            std::array<std::byte, 16384> bytes;
            std::size_t delivered_bytes = 0;
            auto flush = [&]() noexcept {
                if (delivered_bytes) {
                    session.count_traffic(upstream, delivered_bytes);
                    session.touched = Clock::now();
                    delivered_bytes = 0;
                }
            };
            while (remaining && !session.closed) {
                auto size = ::read(pipe.fd[0], bytes.data(), std::min(remaining, bytes.size()));
                if (size < 0 && errno == EINTR) continue;
                if (size <= 0) {
                    flush();
                    co_return false;
                }
                auto buffer = std::span(bytes).first(static_cast<std::size_t>(size));
                remaining -= buffer.size();
                while (!buffer.empty() && !session.closed) {
                    auto [error, written] = co_await output.write_some(
                        capy::const_buffer(buffer.data(), buffer.size()));
                    if (written) delivered_bytes += written;
                    if (error || !written) {
                        flush();
                        co_return false;
                    }
                    buffer = buffer.subspan(written);
                }
            }
            flush();
            co_return !session.closed;
        }
    }

    auto SplicePipePool::acquire() noexcept -> Pipe {
        if (!free_.empty()) {
            auto pipe = free_.back().pipe;
            free_.pop_back();
            return pipe;
        }
        return create_splice_pipe();
    }

    auto SplicePipePool::release(Pipe pipe, bool clean, std::size_t max_cached,
        Clock::time_point now) noexcept -> void {
        if (!pipe.valid()) return;
        if (clean && free_.size() < max_cached) {
            try {
                free_.push_back({pipe, now});
                return;
            } catch (...) {}
        }
        close_pipe(pipe);
    }

    auto SplicePipePool::reap(Clock::time_point now) noexcept -> void {
        thread_pipe_pool().reap(now);
        if (free_.empty()) return;
        std::erase_if(free_, [now](Entry& entry) {
            if (now - entry.idle_since >= kIdleTtl) {
                close_pipe(entry.pipe);
                return true;
            }
            return false;
        });
    }

    auto SplicePipePool::clear() noexcept -> void {
        thread_pipe_pool().clear();
        for (auto& entry : free_) close_pipe(entry.pipe);
        free_.clear();
    }

    auto Server::set_tcp_splice_pipes(std::size_t maximum) -> bool {
        if (running || (listener && listener->is_open()) || !workers.empty() || quota.used() != 0) return false;
        if (maximum) {
            struct sigaction action{};
            if (::sigaction(SIGPIPE, nullptr, &action) < 0 || action.sa_handler != SIG_IGN) return false;
            splice_pipes.emplace(maximum);
            splice_max_idle_pipes = std::clamp<std::size_t>(maximum / 4, SplicePipePool::kMaxIdlePipes, 256);
        } else {
            splice_pipes.reset();
            splice_max_idle_pipes = SplicePipePool::kMaxIdlePipes;
        }
        return true;
    }

    auto relay_splice(Session& session, bool upstream)
        -> capy::task<std::optional<bool>> {
        auto& input = upstream ? session.client : session.target;
        auto& output = upstream ? session.target : session.client;
        if (session.closed) co_return false;
        auto lease = session.splice_pipes->try_acquire();
        if (!lease) co_return std::nullopt;
        auto const max_cached = std::min(session.splice_pipes->limit(), session.splice_max_idle_pipes);
        auto pipe = session.splice_pipe_pool ? session.splice_pipe_pool->acquire() : thread_pipe_pool().acquire();
        if (!pipe.valid()) co_return std::nullopt;

        std::size_t remaining = 0;
        std::size_t burst_delivered = 0;
        auto flush_accounting = [&]() noexcept {
            if (burst_delivered) {
                session.count_traffic(upstream, burst_delivered);
                session.touched = Clock::now();
                burst_delivered = 0;
            }
        };
        PipeLease pipe_lease{session.splice_pipe_pool, pipe, remaining, max_cached};

        constexpr auto flags = SPLICE_F_MOVE | SPLICE_F_NONBLOCK;
        auto const chunk = std::min<std::size_t>(pipe.capacity, SplicePipePool::kTargetPipeSize);
        constexpr std::size_t kYieldBurst = 256 * 1024;

        while (!session.closed) {
            int const in_fd = input.native_handle();
            if (in_fd < 0) {
                flush_accounting();
                co_return false;
            }
            auto received = ::splice(in_fd, nullptr, pipe.fd[1], nullptr, chunk, flags);
            if (received < 0) {
                auto error = errno;
                if (error == EINTR) continue;
                if (splice_unavailable(error)) {
                    pipe_lease.mark_dirty();
                    flush_accounting();
                    co_return std::nullopt;
                }
                if (error != EAGAIN) {
                    pipe_lease.mark_dirty();
                    flush_accounting();
                    co_return false;
                }
                flush_accounting();
                auto [wait_error] = co_await input.wait(io::wait_type::read);
                if (wait_error || session.closed) co_return false;
                continue;
            }
            if (received == 0) {
                flush_accounting();
                session.mark_half_closed();
                (void)output.shutdown(io::shutdown_send);
                co_return true;
            }
            remaining = static_cast<std::size_t>(received);
            while (remaining && !session.closed) {
                int const out_fd = output.native_handle();
                if (out_fd < 0) {
                    flush_accounting();
                    co_return false;
                }
                auto written = ::splice(pipe.fd[0], nullptr, out_fd, nullptr, remaining, flags);
                if (written > 0) {
                    auto size = static_cast<std::size_t>(written);
                    burst_delivered += size;
                    remaining -= size;
                    continue;
                }
                if (written == 0) {
                    pipe_lease.mark_dirty();
                    flush_accounting();
                    co_return false;
                }
                auto error = errno;
                if (error == EINTR) continue;
                auto backpressure = error == EAGAIN;
                if (!backpressure && !splice_unavailable(error)) {
                    pipe_lease.mark_dirty();
                    flush_accounting();
                    co_return false;
                }
                flush_accounting();
                if (!backpressure) {
                    pipe_lease.mark_dirty();
                    if (!co_await drain_splice_pipe(pipe, output, session, upstream, remaining)) co_return false;
                    co_return std::nullopt;
                }
                auto [wait_error] = co_await output.wait(io::wait_type::write);
                if (wait_error || session.closed) co_return false;
            }
            if (burst_delivered < kYieldBurst) continue;
            auto const active_sessions = session.registry ? session.registry->size() : std::size_t{1};
            auto const yield_limit = active_sessions <= 32 ? (kYieldBurst * 8) : kYieldBurst;
            if (!session.closed && burst_delivered >= yield_limit) {
                flush_accounting();
                co_await capy::yield_to_executor();
            }
        }
        flush_accounting();
        co_return false;
    }
}
