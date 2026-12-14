module;
#include <fcntl.h>
#include <sys/epoll.h>
#include <unistd.h>

module net.stream_datagram_wait;
import std;
import capy;
import corosio;

namespace net::stream_datagrams {
    DirectSocketWait::DirectSocketWait(corosio::io_context& ctx) {
        ep_ = ::epoll_create1(EPOLL_CLOEXEC);
        int pfds[2]{-1, -1};
        if (ep_ >= 0 && ::pipe2(pfds, O_NONBLOCK | O_CLOEXEC) == 0) {
            wake_rd_ = pfds[0];
            wake_wr_ = pfds[1];
            epoll_event ev{.events = EPOLLIN, .data = {.fd = wake_rd_}};
            if (::epoll_ctl(ep_, EPOLL_CTL_ADD, wake_rd_, &ev) != 0) {
                ::close(wake_rd_);
                ::close(wake_wr_);
                wake_rd_ = wake_wr_ = -1;
            }
        }
        if (ep_ >= 0) {
            desc_.emplace(ctx);
            if (desc_->assign(ep_)) {
                desc_.reset();
                ::close(ep_);
                ep_ = -1;
            }
        }
    }

    DirectSocketWait::~DirectSocketWait() {
        stop();
        desc_.reset();
        ep_ = -1;
    }

    auto DirectSocketWait::watch(std::array<int, 2> fds) noexcept -> void {
        if (stopped_ || ep_ < 0) return;
        for (std::size_t i = 0; i < 2; ++i) {
            if (fds[i] == watched_[i]) continue;
            if (watched_[i] >= 0) {
                (void)::epoll_ctl(ep_, EPOLL_CTL_DEL, watched_[i], nullptr);
                watched_[i] = -1;
            }
            if (fds[i] >= 0) {
                epoll_event ev{.events = EPOLLIN, .data = {.fd = fds[i]}};
                if (::epoll_ctl(ep_, EPOLL_CTL_ADD, fds[i], &ev) == 0) watched_[i] = fds[i];
            }
        }
    }

    auto DirectSocketWait::watch_and_notify(std::array<int, 2> fds) noexcept -> void {
        if (stopped_ || ep_ < 0) return;
        bool changed = false;
        for (std::size_t i = 0; i < 2; ++i) {
            if (fds[i] == watched_[i]) continue;
            if (watched_[i] >= 0) {
                (void)::epoll_ctl(ep_, EPOLL_CTL_DEL, watched_[i], nullptr);
                watched_[i] = -1;
            }
            if (fds[i] >= 0) {
                epoll_event ev{.events = EPOLLIN, .data = {.fd = fds[i]}};
                if (::epoll_ctl(ep_, EPOLL_CTL_ADD, fds[i], &ev) == 0) { watched_[i] = fds[i]; changed = true; }
            }
        }
        if (changed) notify();
    }

    auto DirectSocketWait::notify() const noexcept -> void {
        if (wake_wr_ >= 0) {
            char b = 1;
            (void)::write(wake_wr_, &b, 1);
        }
    }

    auto DirectSocketWait::wait(bool brief) -> capy::task<bool> {
        using namespace std::chrono_literals;
        if (stopped_) co_return false;
        if (!desc_) {
            auto [ec] = co_await corosio::delay(brief ? 1ms : 5ms);
            co_return !ec && !stopped_;
        }
        if (brief) {
            co_await corosio::delay(1ms);
            co_return !stopped_;
        }
        auto [ec] = co_await desc_->wait(corosio::wait_type::read);
        if (wake_rd_ >= 0) {
            std::array<char, 64> buf{};
            while (::read(wake_rd_, buf.data(), buf.size()) > 0) {}
        }
        co_return !ec && !stopped_;
    }

    auto DirectSocketWait::stop() noexcept -> void {
        if (stopped_) return;
        stopped_ = true;
        notify();
        if (desc_) desc_->close();
        if (wake_rd_ >= 0) { ::close(wake_rd_); wake_rd_ = -1; }
        if (wake_wr_ >= 0) { ::close(wake_wr_); wake_wr_ = -1; }
    }
}
