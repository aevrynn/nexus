module;
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

module cli.proxy_control_wake;
import std;
import capy;
import cli.posix_pipe;
import cli.proxy_run_state;
import corosio;

namespace cli::run_detail {
    namespace {
        static_assert(std::atomic<int>::is_always_lock_free);
        std::atomic<int> fetch_stop_writer{-1};

        struct ScopedFd {
            int fd = -1;
            ~ScopedFd() { if (fd >= 0) ::close(fd); }
            auto release() noexcept -> int { return std::exchange(fd, -1); }
        };
    }

    // Closing the sole writer wakes the reader with EOF. Exchanging ownership
    // keeps repeated signals and shutdown from closing a recycled descriptor.
    auto notify_fetch_stop_signal_safe() noexcept -> void {
        int const saved_errno = errno;
        if (int fd = fetch_stop_writer.exchange(-1, std::memory_order_acq_rel); fd >= 0)
            (void)::close(fd);
        errno = saved_errno;
    }

    auto SignalStopBridge::arm() noexcept -> bool {
        if (reader_.joinable()) return true;
        int fds[2]{-1, -1};
        if (!cli::create_nonblock_cloexec_pipe(fds)) return false;
        ScopedFd rd{fds[0]}, wr{fds[1]};
        int flags = ::fcntl(rd.fd, F_GETFL, 0);
        if (flags < 0 || ::fcntl(rd.fd, F_SETFL, flags & ~O_NONBLOCK) != 0) return false;
        try {
            reader_ = std::thread([fd = rd.fd] {
                char byte;
                while (::read(fd, &byte, 1) < 0 && errno == EINTR) {}
                (void)::close(fd);
                if (stopped.load(std::memory_order_acquire)) cli::request_proxy_stop();
            });
        } catch (...) { return false; }
        (void)rd.release();
        // Acquire a possible earlier signal's exchange before testing stopped.
        // A signal racing after publication instead takes and closes our fd.
        int expected = -1;
        if (!fetch_stop_writer.compare_exchange_strong(expected, wr.fd, std::memory_order_acq_rel)) {
            (void)::close(wr.release());
            reader_.join();
            return false;
        }
        (void)wr.release();
        if (stopped.load(std::memory_order_acquire)) notify_fetch_stop_signal_safe();
        return true;
    }

    SignalStopBridge::~SignalStopBridge() {
        if (!reader_.joinable()) return;
        notify_fetch_stop_signal_safe();
        reader_.join();
    }

    auto ControlEventBridge::arm_one(std::size_t idx, int src_fd) -> void {
        if (src_fd < 0 || !io_ || !state_ || state_->detached.load(std::memory_order_acquire)) return;
        auto& w = state_->watchers[idx];
        if (!w.desc) {
            ScopedFd dup_fd{::fcntl(src_fd, F_DUPFD_CLOEXEC, 0)};
            if (dup_fd.fd < 0) return;
            int const fl = ::fcntl(dup_fd.fd, F_GETFL, 0);
            if (fl < 0 || ::fcntl(dup_fd.fd, F_SETFL, fl | O_NONBLOCK) != 0) return;
            try {
                w.desc.emplace(*io_);
                if (w.desc->assign(dup_fd.fd)) { w.desc.reset(); return; }
                (void)dup_fd.release();
            } catch (...) {
                w.desc.reset();
                return;
            }
        }
        if (w.in_flight) return;
        w.in_flight = true;
        auto st = state_;
        auto wait_once = [](std::shared_ptr<SharedState> s, std::size_t i) -> capy::task<> {
            auto& entry = s->watchers[i];
            if (entry.desc) (void)co_await entry.desc->wait(corosio::wait_type::read);
            if (!s->detached.load(std::memory_order_acquire) && s->io) s->io->stop();
        };
        auto finish = [st, idx]() noexcept {
            st->watchers[idx].in_flight = false;
            if (st->detached.load(std::memory_order_acquire)) {
                st->watchers[idx].desc.reset();
                if (st->io && std::ranges::none_of(st->watchers, [](auto const& x) { return x.in_flight; }))
                    st->io->stop();
            }
        };
        try {
            capy::run_async(io_->get_executor(),
                [finish]() noexcept { finish(); },
                [finish](std::exception_ptr) noexcept { finish(); })(wait_once(st, idx));
        } catch (...) { w.in_flight = false; }
    }

    ControlEventBridge::ControlEventBridge() noexcept = default;
    ControlEventBridge::~ControlEventBridge() { detach(); }

    auto ControlEventBridge::attach(corosio::io_context* io, int uds_listen_fd, int http_listen_fd) noexcept -> void {
        if (state_ || wake_rd_ >= 0 || wake_wr_ >= 0) detach();
        io_ = io;
        uds_fd_ = uds_listen_fd;
        http_fd_ = http_listen_fd;
        try {
            state_ = std::make_shared<SharedState>();
            state_->io = io;
        } catch (...) {
            state_.reset();
        }
        if (wake_rd_ < 0) {
            int fds[2]{-1, -1};
            if (cli::create_nonblock_cloexec_pipe(fds)) {
                std::lock_guard lock(wake_pipe_mutex());
                wake_rd_ = fds[0];
                wake_wr_ = fds[1];
                wake_write_fd.store(wake_wr_, std::memory_order_seq_cst);
            }
        }
    }

    auto ControlEventBridge::has_events() const noexcept -> bool {
        return wake_rd_ >= 0 || uds_fd_ >= 0 || http_fd_ >= 0;
    }

    auto ControlEventBridge::arm() -> void {
        if (!io_ || !state_ || state_->detached.load(std::memory_order_acquire)) return;
        arm_one(0, wake_rd_);
        arm_one(1, uds_fd_);
        arm_one(2, http_fd_);
    }

    auto ControlEventBridge::drain_wake_pipe() noexcept -> void {
        if (wake_rd_ < 0) return;
        std::array<char, 64> junk{};
        while (::read(wake_rd_, junk.data(), junk.size()) > 0) {}
    }

    auto ControlEventBridge::wait_idle(std::chrono::milliseconds wait) noexcept -> void {
        std::array<pollfd, 3> pfds{};
        nfds_t n = 0;
        for (int fd : {wake_rd_, uds_fd_, http_fd_})
            if (fd >= 0) pfds[n++] = {fd, POLLIN, 0};
        if (n > 0) {
            int const ms = static_cast<int>(std::clamp<long long>(wait.count(), 0, 500));
            (void)::poll(pfds.data(), n, ms);
            drain_wake_pipe();
            return;
        }
        wait_proxy_wakeup(wait);
    }

    auto ControlEventBridge::detach() noexcept -> void {
        auto st = std::move(state_);
        if (st) st->detached.store(true, std::memory_order_release);
        {
            std::lock_guard lock(wake_pipe_mutex());
            if (wake_wr_ >= 0) {
                int expected = wake_wr_;
                (void)wake_write_fd.compare_exchange_strong(expected, -1, std::memory_order_seq_cst);
                while (wake_write_inflight.load(std::memory_order_seq_cst) != 0)
                    std::this_thread::yield();
                char b = 1;
                (void)::write(wake_wr_, &b, 1);
                ::close(wake_wr_);
                wake_wr_ = -1;
            }
        }
        if (st) {
            for (auto& w : st->watchers) if (w.desc) w.desc->close();
            if (io_) {
                auto any_in_flight = [&] {
                    return std::ranges::any_of(st->watchers, [](auto const& w) { return w.in_flight; });
                };
                io_->restart();
                (void)io_->poll();
                if (any_in_flight()) {
                    try {
                        auto const deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
                        while (any_in_flight()) {
                            auto const now = std::chrono::steady_clock::now();
                            if (now >= deadline) break;
                            io_->restart();
                            if (!io_->run_for(deadline - now)) break;
                        }
                        io_->restart();
                        (void)io_->poll();
                    } catch (...) {}
                }
            }
            for (auto& w : st->watchers) {
                if (!w.in_flight) w.desc.reset();
            }
            st->io = nullptr;
        }
        io_ = nullptr;
        if (wake_rd_ >= 0) { ::close(wake_rd_); wake_rd_ = -1; }
        uds_fd_ = -1;
        http_fd_ = -1;
    }
}
