export module coro.async_scheduler;
import std;
import capy;
import corosio;

export namespace coro {
    using SchedulerClock = std::chrono::steady_clock;

    // Drive an existing client executor while it is idle. A cached HTTP/2
    // connection can keep the context alive, so finish on the timer's own
    // completion and leave unrelated work intact for the next request.
    inline auto wait_on_executor(corosio::io_context& io, SchedulerClock::time_point deadline,
                                 std::stop_token token = {}) -> void {
        if (token.stop_requested() || deadline <= SchedulerClock::now()) return;
        auto delay = [](SchedulerClock::time_point until) -> capy::task<> {
            (void)co_await corosio::delay(until);
        };
        bool done = false;
        auto finish = [&]() noexcept { done = true; io.stop(); };
        io.restart();
        capy::run_async(io.get_executor(), token, finish,
            [finish](std::exception_ptr) noexcept { finish(); })(delay(deadline));
        while (!done) {
            if (io.stopped()) io.restart();
            if (!io.run() && !io.stopped()) break;
        }
    }

    // True means the caller requested cancellation.
    inline auto async_wait_until(SchedulerClock::time_point deadline, std::stop_token token = {}) noexcept -> bool {
        if (token.stop_requested()) return true;
        if (deadline <= SchedulerClock::now()) return false;
        try {
            auto io = corosio::make_io_context(false);
            wait_on_executor(io, deadline, token);
        } catch (...) {}
        return token.stop_requested();
    }

    inline auto async_wait_for(std::chrono::milliseconds duration, std::stop_token token = {}) noexcept -> bool {
        if (duration <= std::chrono::milliseconds::zero()) return token.stop_requested();
        return async_wait_until(SchedulerClock::now() + duration, std::move(token));
    }

    // Native Corosio event-driven background loop (zero std::condition_variable, zero fixed-interval polling).
    // `step(stop_token)` returns:
    //   - std::nullopt to exit
    //   - SchedulerClock::time_point::max() to wait indefinitely for notify()/stop
    //   - a steady_clock deadline to co_await corosio::timeout(wake.wait(), deadline)
    class AsyncLoop {
        std::shared_ptr<capy::BoundWake<corosio::io_context>> wake_{
            std::make_shared<capy::BoundWake<corosio::io_context>>()};
        std::atomic_bool notified_{false};
        std::jthread worker_;

    public:
        AsyncLoop() = default;
        AsyncLoop(AsyncLoop const&) = delete;
        auto operator=(AsyncLoop const&) -> AsyncLoop& = delete;
        ~AsyncLoop() { stop(); }

        [[nodiscard]] auto running() const noexcept -> bool { return worker_.joinable(); }

        auto notify() noexcept -> void {
            // A running step rechecks this flag before waiting. Only the
            // first notification needs to cross the executor boundary.
            if (!notified_.exchange(true, std::memory_order_acq_rel)) (void)wake_->notify();
        }

        auto stop() noexcept -> void {
            if (!worker_.joinable()) return;
            worker_.request_stop(); // The stop callback wakes an idle worker.
            worker_.join();
        }

        template<class StepFn>
        auto start(StepFn&& step) -> void {
            stop();
            notified_.store(false, std::memory_order_relaxed);
            auto wake = wake_;
            worker_ = std::jthread([this, wake, fn = std::forward<StepFn>(step)](std::stop_token token) mutable {
                auto io = corosio::make_io_context(false);
                wake->attach(io);
                struct CloseGuard {
                    std::shared_ptr<capy::BoundWake<corosio::io_context>> const& w;
                    ~CloseGuard() { w->close(); }
                } close_guard{wake};
                std::stop_callback on_stop(token, [wake]() noexcept { (void)wake->notify(); });
                auto task = [&]() -> capy::task<> {
                    while (!token.stop_requested()) {
                        wake->event().clear();
                        (void)notified_.exchange(false, std::memory_order_acquire);
                        if (token.stop_requested()) break;
                        auto next = fn(token);
                        if (!next || token.stop_requested()) break;
                        if (notified_.load(std::memory_order_acquire) || wake->event().is_set()) continue;
                        if (*next == SchedulerClock::time_point::max()) {
                            (void)co_await wake->event().wait();
                        } else if (*next > SchedulerClock::now()) {
                            (void)co_await corosio::timeout(wake->event().wait(), *next);
                        }
                    }
                };
                capy::run_async(io.get_executor())(task());
                io.run();
            });
        }
    };
}
