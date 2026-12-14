module;
#include <fcntl.h>
#include <unistd.h>

module cli.rule_watch_client;
import std;
import capy;
import corosio;

namespace cli::rule_fetch_detail {
    namespace {
        struct ScopedFd {
            int fd = -1;
            ~ScopedFd() { if (fd >= 0) ::close(fd); }
            auto release() noexcept -> int { return std::exchange(fd, -1); }
        };

        auto run_corosio_wait(corosio::io_context& ctx, int wake_fd,
            std::chrono::steady_clock::time_point next) -> bool {
            if (wake_fd < 0) return false;
            ScopedFd dup_fd{::fcntl(wake_fd, F_DUPFD_CLOEXEC, 0)};
            if (dup_fd.fd < 0) return false;
            int const fl = ::fcntl(dup_fd.fd, F_GETFL, 0);
            if (fl < 0 || ::fcntl(dup_fd.fd, F_SETFL, fl | O_NONBLOCK) != 0) return false;
            corosio::posix_stream_descriptor desc(ctx);
            if (desc.assign(dup_fd.fd)) return false;
            (void)dup_fd.release();
            bool done = false;
            auto waiter = [](corosio::posix_stream_descriptor& d,
                             std::chrono::steady_clock::time_point dl) -> capy::task<> {
                (void)co_await corosio::timeout(d.wait(corosio::wait_type::read), dl);
            };
            ctx.restart();
            capy::run_async(ctx.get_executor(),
                [&]() noexcept { done = true; ctx.stop(); },
                [&](std::exception_ptr) noexcept { done = true; ctx.stop(); })(waiter(desc, next));
            while (!done) {
                if (ctx.stopped()) ctx.restart();
                if (!ctx.run() && !ctx.stopped()) break;
            }
            return true;
        }
    }

    auto wait_watch_interval(WatchState& watch, std::chrono::steady_clock::time_point next) -> void {
        if (interrupted.load(std::memory_order_acquire) || std::chrono::steady_clock::now() >= next) return;
        if (watch.client && run_corosio_wait(watch.client->executor(), watch.wake_fd, next)) return;
        auto local_io = corosio::make_io_context(false);
        if (run_corosio_wait(local_io, watch.wake_fd, next)) return;
        auto waiter = [](std::chrono::steady_clock::time_point dl) -> capy::task<> {
            while (!interrupted.load(std::memory_order_acquire)) {
                auto const now = std::chrono::steady_clock::now();
                if (now >= dl) co_return;
                auto [ec] = co_await corosio::delay(std::min(dl, now + std::chrono::milliseconds(50)));
                if (ec) co_return;
            }
        };
        capy::run_async(local_io.get_executor())(waiter(next));
        local_io.run();
    }
}
