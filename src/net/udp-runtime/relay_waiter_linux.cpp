// Event-driven epoll readiness waiter for native UDP relay sockets (Linux).
module;
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>

module net.udp_runtime.relay_waiter;
import std;
import containers.flat_hash_map;
import capy;
import corosio;

namespace net::udp_flow::detail {
    UdpRelayWaiter::UdpRelayWaiter(corosio::io_context& ctx) {
        ep_ = ::epoll_create1(EPOLL_CLOEXEC);
        if (ep_ < 0) return;
        wake_efd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (wake_efd_ >= 0) {
            epoll_event ev{.events = EPOLLIN, .data = {.fd = wake_efd_}};
            if (::epoll_ctl(ep_, EPOLL_CTL_ADD, wake_efd_, &ev) != 0) {
                ::close(wake_efd_);
                wake_efd_ = -1;
            }
        }
        desc_.emplace(ctx);
        if (desc_->assign(ep_)) {
            desc_.reset();
            ::close(ep_);
            ep_ = -1;
            if (wake_efd_ >= 0) { ::close(wake_efd_); wake_efd_ = -1; }
        }
    }

    UdpRelayWaiter::~UdpRelayWaiter() { stop(); }

    auto UdpRelayWaiter::enabled() const noexcept -> bool {
        return desc_.has_value() && ep_ >= 0;
    }

    auto UdpRelayWaiter::add(int fd, std::uint64_t key) noexcept -> void {
        if (stopped_ || ep_ < 0 || fd < 0) return;
        try {
            epoll_event ev{.events = EPOLLIN, .data = {.fd = fd}};
            if (::epoll_ctl(ep_, EPOLL_CTL_ADD, fd, &ev) == 0) fds_[fd] = key;
        } catch (...) {
            (void)::epoll_ctl(ep_, EPOLL_CTL_DEL, fd, nullptr);
        }
    }

    auto UdpRelayWaiter::remove(int fd) noexcept -> void {
        if (fd < 0) return;
        fds_.erase(fd);
        if (ep_ >= 0) (void)::epoll_ctl(ep_, EPOLL_CTL_DEL, fd, nullptr);
    }

    auto UdpRelayWaiter::notify() const noexcept -> void {
        if (wake_efd_ >= 0) {
            std::uint64_t one = 1;
            (void)::write(wake_efd_, &one, sizeof(one));
        }
    }

    auto UdpRelayWaiter::wait_ready(std::span<std::uint64_t> out) -> capy::task<std::size_t> {
        while (!stopped_ && desc_ && ep_ >= 0) {
            std::array<epoll_event, 32> events{};
            int const max_ev = static_cast<int>(std::min(events.size(), out.size()));
            int n = ::epoll_wait(ep_, events.data(), max_ev, 0);
            std::size_t count = 0;
            for (int i = 0; i < n; ++i) {
                int const fd = events[i].data.fd;
                if (fd == wake_efd_) {
                    std::uint64_t sink = 0;
                    while (::read(wake_efd_, &sink, sizeof(sink)) > 0) {}
                    continue;
                }
                auto it = fds_.find(fd);
                if (it == fds_.end()) continue;
                std::uint64_t const key = it->second;
                bool dup = false;
                for (std::size_t j = 0; j < count; ++j)
                    if (out[j] == key) { dup = true; break; }
                if (!dup && count < out.size()) out[count++] = key;
            }
            if (count > 0) co_return count;
            if (stopped_) co_return 0;
            auto [ec] = co_await desc_->wait(corosio::wait_type::read);
            if (ec || stopped_) co_return 0;
        }
        co_return 0;
    }

    auto UdpRelayWaiter::stop() noexcept -> void {
        if (std::exchange(stopped_, true)) return;
        notify();
        fds_.clear();
        if (desc_) { desc_->close(); desc_.reset(); }
        ep_ = -1;
        if (wake_efd_ >= 0) { ::close(wake_efd_); wake_efd_ = -1; }
    }
}
