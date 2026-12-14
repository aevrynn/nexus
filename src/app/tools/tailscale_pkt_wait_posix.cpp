// Generic POSIX event-driven PktWaiter using self-pipe and duped Corosio descriptors.
module;
#include <fcntl.h>
#include <unistd.h>

module cli.tailscale_pkt_wait;
import std;
import capy;
import corosio;
import cli.posix_pipe;

namespace cli::tailscale_endpoint {
    namespace io = ::corosio;

    namespace {
        using WaitTask = capy::task<capy::results<>>;

        auto dup_cloexec(int fd) noexcept -> int {
            if (fd < 0) return -1;
            int d = -1;
#ifdef F_DUPFD_CLOEXEC
            d = ::fcntl(fd, F_DUPFD_CLOEXEC, 0);
            if (d >= 0) return d;
#endif
            d = ::dup(fd);
            if (d < 0) return -1;
            int fl = ::fcntl(d, F_GETFD);
            if (fl < 0 || ::fcntl(d, F_SETFD, fl | FD_CLOEXEC) != 0) { ::close(d); return -1; }
            return d;
        }
    }

    PktWaiter::PktWaiter() = default;
    PktWaiter::~PktWaiter() { close(); }

    auto PktWaiter::init(io::io_context& ctx) noexcept -> void {
        std::lock_guard lk(wake_mu_);
        if (wake_desc_ || closed_.load(std::memory_order_acquire)) return;
        int pfds[2]{-1, -1};
        if (!cli::create_nonblock_cloexec_pipe(pfds)) return;
        wake_rd_ = pfds[0]; wake_wr_ = pfds[1];
        wake_desc_.emplace(ctx);
        if (wake_desc_->assign(wake_rd_)) {
            wake_desc_.reset(); ::close(wake_rd_); ::close(wake_wr_);
            wake_rd_ = wake_wr_ = -1;
        } else {
            wake_rd_ = -1; // Owned by wake_desc_ now.
        }
    }

    auto PktWaiter::sync_fd(io::io_context& ctx, std::size_t idx, int fd, bool force_reset) noexcept -> void {
        if (!force_reset && fd == watched_[idx]) return;
        if (fd_desc_[idx]) { fd_desc_[idx]->close(); fd_desc_[idx].reset(); }
        watched_[idx] = -1;
        if (fd < 0) return;
        int dup_fd = dup_cloexec(fd);
        if (dup_fd < 0) return;
        fd_desc_[idx].emplace(ctx);
        if (fd_desc_[idx]->assign(dup_fd)) {
            fd_desc_[idx].reset(); ::close(dup_fd); return;
        }
        watched_[idx] = fd;
    }

    auto PktWaiter::drain_wake() noexcept -> void {
        if (!wake_desc_) return;
        int fd = wake_desc_->native_handle();
        if (fd < 0) return;
        char buf[64];
        while (::read(fd, buf, sizeof(buf)) > 0) {}
    }

    auto PktWaiter::notify() noexcept -> void {
        std::lock_guard lk(wake_mu_);
        if (wake_wr_ >= 0) { char b = 1; (void)::write(wake_wr_, &b, 1); }
    }

    auto PktWaiter::wait(io::io_context& ctx, std::array<int, 2> fds,
                         std::chrono::steady_clock::time_point until, std::uint64_t tun_gen) -> capy::task<bool> {
        init(ctx);
        if (closed_.load(std::memory_order_acquire)) co_return false;
        if (!wake_desc_) {
            auto [ec] = co_await io::delay(std::chrono::milliseconds(5));
            co_return !ec && !closed_.load(std::memory_order_acquire);
        }
        bool const reset_tun = tun_gen != watched_tun_gen_;
        watched_tun_gen_ = tun_gen;
        sync_fd(ctx, 0, fds[0], false);
        sync_fd(ctx, 1, fds[1], reset_tun);
        auto wait_desc = [](io::posix_stream_descriptor& d) -> WaitTask {
            auto [ec] = co_await d.wait(io::wait_type::read);
            co_return capy::results<>{ec};
        };
        auto wait_until = [](std::chrono::steady_clock::time_point dl) -> WaitTask {
            auto [ec] = co_await io::delay(dl);
            co_return capy::results<>{ec};
        };
        std::vector<WaitTask> waits;
        waits.reserve(4);
        waits.push_back(wait_desc(*wake_desc_));
        if (fd_desc_[0]) waits.push_back(wait_desc(*fd_desc_[0]));
        if (fd_desc_[1]) waits.push_back(wait_desc(*fd_desc_[1]));
        waits.push_back(wait_until(until));
        (void)co_await capy::when_any(std::move(waits));
        drain_wake();
        co_return !closed_.load(std::memory_order_acquire);
    }

    auto PktWaiter::cancel() noexcept -> void {
        closed_.store(true, std::memory_order_release);
        notify();
    }

    auto PktWaiter::close() noexcept -> void {
        closed_.store(true, std::memory_order_release);
        {
            std::lock_guard lk(wake_mu_);
            if (wake_desc_) { wake_desc_->close(); wake_desc_.reset(); }
            if (wake_rd_ >= 0) { ::close(wake_rd_); wake_rd_ = -1; }
            if (wake_wr_ >= 0) { ::close(wake_wr_); wake_wr_ = -1; }
        }
        for (std::size_t i = 0; i < 2; ++i) {
            if (fd_desc_[i]) { fd_desc_[i]->close(); fd_desc_[i].reset(); }
            watched_[i] = -1;
        }
    }
}
