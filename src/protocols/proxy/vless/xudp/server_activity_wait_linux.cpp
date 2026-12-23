module;
#include <cerrno>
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
            epoll_event ev{.events = EPOLLIN, .data = {.u32 = 0}};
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

    auto ServerActivityWait::watch(int fd, std::uint16_t id) noexcept -> bool {
        // Zero belongs to the wake pipe. All 16-bit session IDs remain usable.
        epoll_event ev{.events = EPOLLIN, .data = {.u32 = 1u + id}};
        return ::epoll_ctl(ep_, EPOLL_CTL_ADD, fd, &ev) == 0;
    }

    auto ServerActivityWait::ready() const noexcept -> std::expected<std::optional<std::uint16_t>, int> {
        // Level-triggered epoll rotates ready sockets across successive polls.
        epoll_event ev{};
        int count = ::epoll_wait(ep_, &ev, 1, 0);
        if (count < 0) return std::unexpected(errno);
        if (!count || !ev.data.u32) return std::nullopt;
        return static_cast<std::uint16_t>(ev.data.u32 - 1);
    }

    auto ServerActivityWait::wait_fds(std::chrono::steady_clock::time_point until,
                                      bool const& closed) -> capy::task<bool> {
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
