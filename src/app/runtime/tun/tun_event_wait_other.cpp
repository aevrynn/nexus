module cli.tun_event_wait;
import std;

namespace cli::tun_enabled {
    auto TunEventWait::start_platform_watchers(int) -> void {}
    auto TunEventWait::stop_platform_watchers(bool) noexcept -> void {}
    auto TunEventWait::stop_uring() noexcept -> void {}
    auto TunEventWait::has_udp_epoll() const noexcept -> bool { return false; }
    auto TunEventWait::watch_udp(std::array<int, 2>, UdpWatchKey) -> void {}
    auto TunEventWait::unwatch_udp(std::array<int, 2>) noexcept -> void {}
    auto TunEventWait::drain_ready_udp_batch(std::span<UdpWatchKey>) -> std::size_t { return 0; }
}
