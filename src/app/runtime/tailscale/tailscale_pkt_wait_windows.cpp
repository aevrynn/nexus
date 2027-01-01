// Windows executor-posted async_event PktWaiter for Tailscale endpoints.
module cli.tailscale_pkt_wait;
import std;
import capy;
import corosio;

namespace cli::tailscale_endpoint {
    namespace io = ::corosio;

    PktWaiter::PktWaiter() = default;
    PktWaiter::~PktWaiter() { close(); }

    auto PktWaiter::init(io::io_context& c) noexcept -> void {
        if (!state_) return;
        if (!state_->closed.load(std::memory_order_acquire)) state_->wake->attach_if_open(c);
    }

    auto PktWaiter::notify() noexcept -> void {
        if (!state_) return;
        state_->pending.store(true, std::memory_order_release);
        (void)state_->wake->notify();
    }

    auto PktWaiter::wait(io::io_context& ctx, std::array<int, 2>,
                         std::chrono::steady_clock::time_point until, std::uint64_t) -> capy::task<bool> {
        init(ctx);
        if (!state_ || state_->closed.load(std::memory_order_acquire)) co_return false;
        if (state_->pending.exchange(false, std::memory_order_acq_rel)) {
            co_return !state_->closed.load(std::memory_order_acquire);
        }
        state_->wake->event().clear();
        if (state_->pending.exchange(false, std::memory_order_acq_rel)) {
            co_return !state_->closed.load(std::memory_order_acquire);
        }
        (void)co_await io::timeout(state_->wake->event().wait(), until);
        state_->pending.store(false, std::memory_order_release);
        co_return state_ && !state_->closed.load(std::memory_order_acquire);
    }

    auto PktWaiter::cancel() noexcept -> void {
        if (!state_) return;
        state_->closed.store(true, std::memory_order_release);
        state_->pending.store(true, std::memory_order_release);
        state_->wake->notify_and_close();
    }

    auto PktWaiter::close() noexcept -> void {
        if (!state_) return;
        state_->closed.store(true, std::memory_order_release);
        state_->wake->close();
        state_->wake->event().set();
    }
}
