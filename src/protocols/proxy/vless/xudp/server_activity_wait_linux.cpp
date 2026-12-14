module;
#include <fcntl.h>
#include <sys/epoll.h>
#include <unistd.h>

module xudp.server_activity_wait;
import std;
import capy;
import corosio;

namespace xudp::detail {
    ServerActivityWait::~ServerActivityWait() {
        if (ep_desc_) { ep_desc_->close(); ep_desc_.reset(); }
        ep_ = -1;
        if (wake_rd_ >= 0) ::close(wake_rd_);
        if (wake_wr_ >= 0) ::close(wake_wr_);
    }

    auto ServerActivityWait::notify() noexcept -> void {
        wake_.set();
        if (wake_wr_ >= 0) {
            char b = 1;
            (void)::write(wake_wr_, &b, 1);
        }
    }

    auto ServerActivityWait::close() noexcept -> void {
        closed_ = true;
        notify();
        if (ep_desc_) { ep_desc_->close(); ep_desc_.reset(); }
        ep_ = -1;
        watched_fds_.clear();
        if (wake_rd_ >= 0) { ::close(wake_rd_); wake_rd_ = -1; }
        if (wake_wr_ >= 0) { ::close(wake_wr_); wake_wr_ = -1; }
    }

    auto ServerActivityWait::prepare(corosio::io_context& ctx) noexcept -> bool {
        if (ep_ < 0 && !closed_ && !epoll_failed_) {
            ep_ = ::epoll_create1(EPOLL_CLOEXEC);
            if (ep_ < 0) {
                epoll_failed_ = true;
                return false;
            }
            int pfds[2]{-1, -1};
            if (::pipe2(pfds, O_NONBLOCK | O_CLOEXEC) != 0) {
                ::close(ep_);
                ep_ = -1;
                epoll_failed_ = true;
                return false;
            }
            wake_rd_ = pfds[0];
            wake_wr_ = pfds[1];
            epoll_event ev{.events = EPOLLIN, .data = {.fd = wake_rd_}};
            if (::epoll_ctl(ep_, EPOLL_CTL_ADD, wake_rd_, &ev) != 0) {
                ::close(wake_rd_);
                ::close(wake_wr_);
                wake_rd_ = wake_wr_ = -1;
                ::close(ep_);
                ep_ = -1;
                epoll_failed_ = true;
                return false;
            }
            ep_desc_.emplace(ctx);
            if (ep_desc_->assign(ep_)) {
                ep_desc_.reset();
                ::close(ep_);
                ep_ = -1;
                if (wake_rd_ >= 0) { ::close(wake_rd_); wake_rd_ = -1; }
                if (wake_wr_ >= 0) { ::close(wake_wr_); wake_wr_ = -1; }
                epoll_failed_ = true;
            }
        }
        return ep_desc_.has_value();
    }

    auto ServerActivityWait::sync_epoll(std::span<int const> current_fds) -> void {
        if (ep_ < 0) return;
        std::vector<int> cur(current_fds.begin(), current_fds.end());
        std::ranges::sort(cur);
        for (int old_fd : watched_fds_)
            if (!std::ranges::binary_search(cur, old_fd)) (void)::epoll_ctl(ep_, EPOLL_CTL_DEL, old_fd, nullptr);
        for (int fd : cur) {
            epoll_event ev{.events = EPOLLIN, .data = {.fd = fd}};
            (void)::epoll_ctl(ep_, EPOLL_CTL_ADD, fd, &ev); // EEXIST for unchanged fds; registers reused fd numbers
        }
        watched_fds_ = std::move(cur);
    }

    auto ServerActivityWait::wait_fds(std::span<int const> current_fds,
                                      std::chrono::steady_clock::time_point until,
                                      bool const& closed) -> capy::task<bool> {
        sync_epoll(current_fds);
        (void)co_await corosio::timeout(ep_desc_->wait(corosio::wait_type::read), until);
        if (wake_rd_ >= 0) {
            std::array<char, 64> b{};
            while (::read(wake_rd_, b.data(), b.size()) > 0) {}
        }
        co_return !closed;
    }

    auto ServerActivityWait::wait_event(std::chrono::steady_clock::time_point until,
                                        bool const& closed) -> capy::task<bool> {
        wake_.clear();
        (void)co_await corosio::timeout(wake_.wait(), until);
        co_return !closed;
    }
}
