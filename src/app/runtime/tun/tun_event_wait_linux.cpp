module;
#include <cerrno>
#include <fcntl.h>
#include <sys/epoll.h>
#include <unistd.h>

module cli.tun_event_wait;
import std;
import containers.flat_hash_map;

namespace cli::tun_enabled {
    namespace {
        struct ScopedFd {
            int fd = -1;
            ~ScopedFd() { if (fd >= 0) ::close(fd); }
            auto release() noexcept -> int { return std::exchange(fd, -1); }
        };
    }

    auto TunEventWait::start_platform_watchers(int uring_fd) -> void {
        {
            ScopedFd ep{::epoll_create1(EPOLL_CLOEXEC)};
            int const ep_raw = ep.fd;
            if (ep_raw >= 0 && init_watcher(2, ep_raw)) {
                (void)ep.release();
                udp_ep_ = ep_raw;
            }
        }
        if (uring_fd >= 0) {
            ScopedFd dup_fd{::fcntl(uring_fd, F_DUPFD_CLOEXEC, 0)};
            int const dup_raw = dup_fd.fd;
            if (dup_raw >= 0 && init_watcher(3, dup_raw)) {
                (void)dup_fd.release();
                uring_dup_ = dup_raw;
            }
        }
    }

    auto TunEventWait::stop_platform_watchers(bool had_state) noexcept -> void {
        if (!had_state) {
            if (uring_dup_ >= 0) ::close(uring_dup_);
            if (udp_ep_ >= 0) ::close(udp_ep_);
        }
        uring_dup_ = -1;
        udp_map_.clear();
        udp_ep_ = -1;
        udp_epoll_degraded_ = false;
    }

    auto TunEventWait::stop_uring() noexcept -> void {
        if (!state_ || uring_dup_ < 0) return;
        state_->uring_stopped.store(true, std::memory_order_release);
        auto& w = state_->watchers[3];
        if (w.desc) {
            w.desc->close();
            if (!w.in_flight) w.desc.reset();
        }
        uring_dup_ = -1;
    }

    auto TunEventWait::has_udp_epoll() const noexcept -> bool {
        return udp_ep_ >= 0 && !udp_epoll_degraded_;
    }

    auto TunEventWait::watch_udp(std::array<int, 2> fds, UdpWatchKey key) -> void {
        if (udp_ep_ < 0) return;
        for (int fd : fds) {
            if (fd < 0 || udp_map_.contains(fd)) continue;
            epoll_event ev{.events = EPOLLIN, .data = {.fd = fd}};
            if (::epoll_ctl(udp_ep_, EPOLL_CTL_ADD, fd, &ev) == 0)
                udp_map_.emplace(fd, key);
            else if (errno != EEXIST)
                udp_epoll_degraded_ = true;
        }
    }

    auto TunEventWait::unwatch_udp(std::array<int, 2> fds) noexcept -> void {
        if (udp_ep_ < 0) return;
        for (int fd : fds) {
            if (fd < 0) continue;
            if (udp_map_.erase(fd)) (void)::epoll_ctl(udp_ep_, EPOLL_CTL_DEL, fd, nullptr);
        }
    }

    auto TunEventWait::drain_ready_udp_batch(std::span<UdpWatchKey> out) -> std::size_t {
        if (udp_ep_ < 0 || udp_map_.empty() || out.empty()) return 0;
        std::array<epoll_event, 64> evs;
        int const cap = static_cast<int>(std::min(out.size(), evs.size()));
        int const n = ::epoll_wait(udp_ep_, evs.data(), cap, 0);
        if (n <= 0) return 0;
        std::size_t count = 0;
        for (int i = 0; i < n; ++i) {
            if (auto it = udp_map_.find(evs[i].data.fd); it != udp_map_.end())
                out[count++] = it->second;
        }
        return count;
    }
}
