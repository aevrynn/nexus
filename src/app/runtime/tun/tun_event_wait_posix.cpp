module;
#include <fcntl.h>
#include <unistd.h>

module cli.tun_event_wait;
import std;
import capy;
import cli.posix_pipe;
import corosio;

namespace cli::tun_enabled {
    namespace {
        struct ScopedFd {
            int fd = -1;
            ~ScopedFd() { if (fd >= 0) ::close(fd); }
            auto release() noexcept -> int { return std::exchange(fd, -1); }
        };
    }

    auto TunEventWait::init_watcher(std::size_t idx, int raw_fd) -> bool {
        if (!state_ || raw_fd < 0 || !io_) return false;
        auto& w = state_->watchers[idx];
        try {
            w.desc.emplace(*io_);
            if (w.desc->assign(raw_fd)) { w.desc.reset(); return false; }
            return true;
        } catch (...) {
            w.desc.reset();
            return false;
        }
    }

    auto TunEventWait::arm_one(std::size_t idx) -> void {
        if (!state_ || state_->stopped.load(std::memory_order_acquire) || !io_) return;
        if (idx == 3 && state_->uring_stopped.load(std::memory_order_acquire)) return;
        auto& w = state_->watchers[idx];
        if (!w.desc || w.in_flight) return;
        w.in_flight = true;
        auto st = state_;
        auto wait_once = [](std::shared_ptr<SharedState> s, std::size_t i) -> capy::task<> {
            auto& entry = s->watchers[i];
            if (entry.desc) (void)co_await entry.desc->wait(corosio::wait_type::read);
            if (!s->stopped.load(std::memory_order_acquire) &&
                !(i == 3 && s->uring_stopped.load(std::memory_order_acquire))) {
                if (i == 0) s->wake_pipe_ready.store(true, std::memory_order_release);
                if (i == 4) s->policy_ready.store(true, std::memory_order_release);
                if (s->io) s->io->stop();
            }
        };
        auto finish = [st, idx]() noexcept {
            st->watchers[idx].in_flight = false;
            if (st->stopped.load(std::memory_order_acquire)) {
                st->watchers[idx].desc.reset();
                if (st->io && std::ranges::none_of(st->watchers, [](auto const& w) { return w.in_flight; }))
                    st->io->stop();
            } else if (idx == 3 && st->uring_stopped.load(std::memory_order_acquire)) {
                st->watchers[idx].desc.reset();
            }
        };
        try {
            capy::run_async(io_->get_executor(),
                [finish]() noexcept { finish(); },
                [finish](std::exception_ptr) noexcept { finish(); })(wait_once(st, idx));
        } catch (...) { w.in_flight = false; }
    }

    TunEventWait::TunEventWait() noexcept = default;
    TunEventWait::~TunEventWait() { stop(); }

    auto TunEventWait::start(corosio::io_context& io, int tun_fd, int uring_fd, void*) -> void {
        if (state_ || io_) stop();
        io_ = &io;
        state_ = std::make_shared<SharedState>();
        state_->io = &io;
        int pfds[2]{-1, -1};
        if (cli::create_nonblock_cloexec_pipe(pfds)) {
            ScopedFd rd{pfds[0]}, wr{pfds[1]};
            if (init_watcher(0, rd.fd)) {
                (void)rd.release();
                wake_rd_ = pfds[0];
                std::lock_guard lock(wake_mu_);
                wake_wr_ = wr.release();
            }
        }
        if (tun_fd >= 0) {
            ScopedFd dup_fd{::fcntl(tun_fd, F_DUPFD_CLOEXEC, 0)};
            int const dup_raw = dup_fd.fd;
            if (dup_raw >= 0 && init_watcher(1, dup_raw)) {
                (void)dup_fd.release();
                tun_dup_ = dup_raw;
            }
        }
        start_platform_watchers(uring_fd);
    }

    auto TunEventWait::watch_policy(int fd) -> void {
        if (fd < 0) return;
        ScopedFd copy{::fcntl(fd, F_DUPFD_CLOEXEC, 0)};
        if (init_watcher(4, copy.fd)) (void)copy.release();
    }

    auto TunEventWait::notify_async() const noexcept -> void {
        std::lock_guard lock(wake_mu_);
        if (wake_wr_ >= 0) {
            wake_written_.store(true, std::memory_order_release);
            char b = 1;
            (void)::write(wake_wr_, &b, 1);
        }
    }

    auto TunEventWait::wake_local() noexcept -> void {
        if (state_ && !state_->stopped.load(std::memory_order_acquire) && io_)
            io_->stop();
    }

    auto TunEventWait::drain_wake() noexcept -> void {
        bool const dirty = (state_ && state_->wake_pipe_ready.exchange(false, std::memory_order_acq_rel)) |
            wake_written_.exchange(false, std::memory_order_acq_rel);
        if (wake_rd_ < 0 || !dirty) return;
        std::array<char, 64> junk;
        while (::read(wake_rd_, junk.data(), junk.size()) > 0) {}
    }

    auto TunEventWait::arm(bool watch_udp) -> void {
        if (!state_) return;
        for (std::size_t i = 0; i < state_->watchers.size(); ++i) {
            if (i != 2 || watch_udp) arm_one(i);
        }
    }

    auto TunEventWait::stop() noexcept -> void {
        auto st = std::move(state_);
        bool const had_state = static_cast<bool>(st);
        if (st) st->stopped.store(true, std::memory_order_release);
        {
            std::lock_guard lock(wake_mu_);
            if (wake_wr_ >= 0) {
                wake_written_.store(true, std::memory_order_release);
                char b = 1;
                (void)::write(wake_wr_, &b, 1);
                ::close(wake_wr_);
                wake_wr_ = -1;
            }
        }
        if (st) {
            for (auto& w : st->watchers) if (w.desc) w.desc->close();
            if (io_) {
                // The last cancellation completion stops the context immediately.
                auto const deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
                while (std::ranges::any_of(st->watchers, [](auto const& w) { return w.in_flight; })) {
                    auto const now = std::chrono::steady_clock::now();
                    if (now >= deadline) break;
                    io_->restart();
                    if (!io_->run_for(deadline - now)) break;
                }
            }
            for (auto& w : st->watchers) {
                if (!w.in_flight) w.desc.reset();
            }
            st->io = nullptr;
        } else {
            if (wake_rd_ >= 0) ::close(wake_rd_);
            if (tun_dup_ >= 0) ::close(tun_dup_);
        }
        stop_platform_watchers(had_state);
        wake_rd_ = -1;
        wake_written_.store(false, std::memory_order_relaxed);
        tun_dup_ = -1;
        io_ = nullptr;
    }
}
