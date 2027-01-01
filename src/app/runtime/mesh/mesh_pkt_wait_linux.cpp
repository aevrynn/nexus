module cli.mesh_pkt_wait;
import std;
import capy;
import corosio;
import net.packet_activity;

namespace cli::mesh_endpoint {
    namespace io = ::corosio;

    auto PktWaiter::init(io::io_context& ctx) noexcept -> void {
        if (!closed_.load(std::memory_order_acquire) && activity_.prepare(ctx))
            ready_.store(true, std::memory_order_release);
    }

    auto PktWaiter::notify() noexcept -> void {
        if (ready_.load(std::memory_order_acquire)) activity_.signal();
    }

    auto PktWaiter::wait(io::io_context& ctx, std::uintptr_t socket, int tun_fd,
                         std::chrono::steady_clock::time_point until, std::uint64_t tun_gen) -> capy::task<bool> {
        using Clock = std::chrono::steady_clock;
        constexpr auto retry = std::chrono::milliseconds(5);
        if (closed_.load(std::memory_order_acquire)) co_return false;
        if (!activity_.watching()) {
            auto [error] = co_await io::delay(std::min(until, Clock::now() + retry));
            // Poll once before relying on a replacement descriptor. Producers
            // may have queued work while the wake descriptor was unavailable.
            if (!error) init(ctx);
            co_return !error && !closed_.load(std::memory_order_acquire);
        }
        auto udp = std::in_range<int>(socket) ? static_cast<int>(socket) : -1;
        std::array fds{udp, tun_fd};
        bool reset_tun = std::exchange(watched_tun_gen_, tun_gen) != tun_gen;
        for (std::size_t i = 0; i < fds.size(); ++i) {
            if (fds[i] == watched_[i] && !(i == 1 && reset_tun)) continue;
            activity_.unwatch(std::exchange(watched_[i], -1));
            if (fds[i] < 0) continue;
            if (activity_.watch(fds[i], i)) watched_[i] = fds[i];
            else until = std::min(until, Clock::now() + retry);
        }
        (void)co_await io::timeout(activity_.wait_readable(), until);
        activity_.acknowledge();
        co_return !closed_.load(std::memory_order_acquire);
    }

    auto PktWaiter::cancel() noexcept -> void {
        if (!closed_.exchange(true, std::memory_order_acq_rel)) notify();
    }

    auto PktWaiter::close() noexcept -> void {
        // DeviceHost has detached and drained all cross-thread callbacks.
        closed_.store(true, std::memory_order_release);
        ready_.store(false, std::memory_order_release);
        activity_.close();
    }
}
