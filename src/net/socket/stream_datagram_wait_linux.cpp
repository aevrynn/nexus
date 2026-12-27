module;
#include <sys/epoll.h>
#include <unistd.h>

module net.stream_datagram_wait;
import std;
import capy;
import corosio;

namespace net::stream_datagrams {
    DirectSocketWait::~DirectSocketWait() { stop(); }

    auto DirectSocketWait::open() noexcept -> void {
        // The descriptor owns the epoll fd after a successful assign.
        try { desc_.emplace(context_); }
        catch (...) { return; }
        int fd = ::epoll_create1(EPOLL_CLOEXEC);
        if (fd < 0) return;
        if (desc_->assign(fd)) { ::close(fd); return; }
        ep_ = fd;
    }

    auto DirectSocketWait::watch(std::array<int, 2> fds) noexcept -> void {
        if (stopped_ || fds == watched_) return;
        if (!started_.is_set()) {
            open();
            started_.set();
        }
        auto old = std::exchange(watched_, fds);
        if (ep_ < 0) return;
        // Level-triggered epoll observes readiness even for a socket added
        // during an outstanding wait. No extra wake pipe or per-send write.
        for (std::size_t i = 0; i < fds.size(); ++i)
            if (old[i] >= 0 && old[i] != fds[i])
                (void)::epoll_ctl(ep_, EPOLL_CTL_DEL, old[i], nullptr);
        for (std::size_t i = 0; i < fds.size(); ++i) {
            if (fds[i] < 0 || fds[i] == old[i]) continue;
            epoll_event ev{.events = EPOLLIN, .data = {.fd = fds[i]}};
            if (::epoll_ctl(ep_, EPOLL_CTL_ADD, fds[i], &ev) != 0) {
                // Keep receiving if the kernel cannot register another watch.
                ep_ = -1;
                desc_->close();
                return;
            }
        }
    }

    auto DirectSocketWait::wait(bool brief) -> capy::task<bool> {
        using namespace std::chrono_literals;
        if (stopped_) co_return false;
        if (ep_ < 0 || brief) {
            auto [ec] = co_await corosio::delay(brief ? 1ms : 5ms);
            co_return !ec && !stopped_;
        }
        auto [ec] = co_await desc_->wait(corosio::wait_type::read);
        co_return !stopped_ && (!ec || ep_ < 0);
    }

    auto DirectSocketWait::stop() noexcept -> void {
        if (stopped_) return;
        stopped_ = true;
        started_.set();
        if (ep_ >= 0) { ep_ = -1; desc_->close(); }
    }
}
