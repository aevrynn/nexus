module cli.mesh_pkt_wait;
import std;
import capy;
import corosio;
import platform.socket_fast_io;
import platform.socket_options;

namespace cli::mesh_endpoint {
    namespace io = ::corosio;

    auto PktWaiter::notify() noexcept -> void {
        if (!pending_.exchange(true, std::memory_order_release)) (void)wake_->notify();
    }

    auto PktWaiter::watch(io::io_context& ctx, std::uintptr_t socket) -> bool {
        // Keep the duplicate across UDP pauses. IOCP binds a socket to its
        // executor once, and a new physical socket gets a new runtime.
        if (watch_ && watched_ == socket) return true;
        auto& next = watch_.emplace(ctx);
        auto duplicate = platform::duplicate_socket_handle(socket);
        if (!duplicate) { watch_.reset(); return false; }
        using Native = decltype(next.native_handle());
        if (!std::in_range<Native>(*duplicate) || next.assign(static_cast<Native>(*duplicate))) {
            platform::close_unadopted_socket(*duplicate);
            watch_.reset();
            return false;
        }
        watched_ = socket;
        return true;
    }

    auto PktWaiter::wait(io::io_context& ctx, std::uintptr_t socket, int,
                         std::chrono::steady_clock::time_point until, std::uint64_t) -> capy::task<bool> {
        using Clock = std::chrono::steady_clock;
        auto& event = wake_->event();
        event.clear();
        if (closed_.load(std::memory_order_acquire)) co_return false;
        if (!pending_.exchange(false, std::memory_order_acquire)) {
            if (socket != platform::kInvalidSocketHandle && watch(ctx, socket)) {
                (void)co_await capy::when_any(event.wait(), watch_->wait(io::wait_type::read), io::delay(until));
            } else {
                if (socket != platform::kInvalidSocketHandle)
                    until = std::min(until, Clock::now() + std::chrono::milliseconds(5));
                (void)co_await io::timeout(event.wait(), until);
            }
            // The caller polls all queues after the wait, including work
            // which arrived between the winning event and this exchange.
            (void)pending_.exchange(false, std::memory_order_acquire);
        }
        co_return !closed_.load(std::memory_order_acquire);
    }

    auto PktWaiter::cancel() noexcept -> void {
        if (!closed_.exchange(true, std::memory_order_acq_rel)) wake_->notify_and_close();
    }

    auto PktWaiter::close() noexcept -> void {
        closed_.store(true, std::memory_order_release);
        wake_->close();
        watch_.reset();
    }
}
