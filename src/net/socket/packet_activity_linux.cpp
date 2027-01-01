module;
#include <cerrno>
#include <sys/eventfd.h>
#include <sys/epoll.h>
#include <unistd.h>

module net.packet_activity;
import std;
import capy;
import corosio;

namespace net::channel::detail {
    ServerActivityWait::~ServerActivityWait() { release(); }

    auto ServerActivityWait::release() noexcept -> void {
        if (ep_desc_) { ep_desc_->close(); ep_desc_.reset(); }
        else if (ep_ >= 0) ::close(ep_);
        ep_ = -1;
        if (wake_fd_ >= 0) ::close(std::exchange(wake_fd_, -1));
    }

    auto ServerActivityWait::notify() noexcept -> void {
        if (wake_fd_ < 0) wake_.set();
        else signal();
    }

    auto ServerActivityWait::signal() noexcept -> void {
        // Control threads only publish close requests. The worker rechecks
        // all pending work after acknowledging this wake.
        if (wake_fd_ < 0 || signaled_.exchange(true, std::memory_order_release)) return;
        std::uint64_t const one=1;
        while (::write(wake_fd_, &one, sizeof(one)) < 0 && errno == EINTR) {}
    }

    auto ServerActivityWait::close() noexcept -> void {
        closed_ = true;
        notify();
        release();
    }

    auto ServerActivityWait::prepare(corosio::io_context& ctx) noexcept -> bool {
        if (ep_desc_ || closed_ || epoll_failed_) return ep_desc_.has_value();
        ep_ = ::epoll_create1(EPOLL_CLOEXEC);
        if (ep_ >= 0) wake_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        epoll_event ev{.events = EPOLLIN, .data = {.u64 = 0}};
        if (wake_fd_ >= 0 && ::epoll_ctl(ep_, EPOLL_CTL_ADD, wake_fd_, &ev) == 0) {
            ep_desc_.emplace(ctx);
            if (!ep_desc_->assign(ep_)) return true;
            ep_desc_.reset();
        }
        release();
        epoll_failed_ = true;
        return false;
    }

    auto ServerActivityWait::watch(int fd, std::uint64_t id) noexcept -> bool {
        // Zero belongs to the wake descriptor. All flow IDs below UINT64_MAX remain usable.
        epoll_event ev{.events = EPOLLIN, .data = {.u64 = 1u + id}};
        return ::epoll_ctl(ep_, EPOLL_CTL_ADD, fd, &ev) == 0;
    }

    auto ServerActivityWait::ready() noexcept -> std::expected<std::optional<std::uint64_t>, int> {
        // Keep IDs only. A slot can retire during an asynchronous reply write.
        if (begin_==end_) {
            epoll_event events[16];
            int count=::epoll_wait(ep_,events,static_cast<int>(ready_ids_.size()),0);
            if (count<0) return std::unexpected(errno);
            begin_=end_=0;
            for (int i=0;i<count;++i)
                if (events[i].data.u64) ready_ids_[end_++]=static_cast<std::uint64_t>(events[i].data.u64-1);
        }
        if (begin_==end_) return std::nullopt;
        return ready_ids_[begin_++];
    }

    auto ServerActivityWait::wait_fds(std::chrono::steady_clock::time_point until,
                                      bool const& closed) -> capy::task<bool> {
        (void)co_await corosio::timeout(ep_desc_->wait(corosio::wait_type::read), until);
        if (wake_fd_ >= 0 && signaled_.load(std::memory_order_acquire)) {
            // A producer can be between setting the flag and writing the fd.
            // Keep the flag on EAGAIN so the next wait consumes that write.
            std::uint64_t value;
            ssize_t rc;
            do { rc = ::read(wake_fd_, &value, sizeof(value)); } while (rc < 0 && errno == EINTR);
            if (rc > 0) (void)signaled_.exchange(false, std::memory_order_acquire);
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
