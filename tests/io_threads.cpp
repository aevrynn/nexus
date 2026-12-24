import std;
import capy;
import coro.async_scheduler;
import corosio;
namespace io = corosio;
using namespace std::chrono_literals;

struct Posted {
    struct promise_type {
        auto get_return_object() -> Posted { return {std::coroutine_handle<promise_type>::from_promise(*this)}; }
        auto initial_suspend() noexcept -> std::suspend_always { return {}; }
        auto final_suspend() noexcept -> std::suspend_never { return {}; }
        auto return_void() noexcept -> void {}
        auto unhandled_exception() noexcept -> void { std::terminate(); }
    };
    std::coroutine_handle<promise_type> handle;
};

auto record(std::atomic<unsigned>& count, std::atomic<bool>& wrong_thread,
            io::io_context::executor_type executor) -> Posted {
    if (!executor.running_in_this_thread()) wrong_thread=true;
    count.fetch_add(1,std::memory_order_relaxed);
    co_return;
}

auto notify(std::promise<void>& signal) -> Posted {
    signal.set_value();
    co_return;
}

auto failing_task() -> capy::task<> {
    throw std::runtime_error("controlled task failure");
    co_return;
}

auto successful_task(std::atomic<unsigned>& success) -> capy::task<> {
    ++success;
    co_return;
}

auto check(bool use_uring) -> bool {
    auto context = io::make_io_context(use_uring);
    auto executor=context.get_executor();
    std::atomic<unsigned> count=0;
    std::atomic<bool> wrong_thread=false;
    executor.on_work_started();
    std::thread worker([&] { (void)context.run(); });
    std::promise<void> ready;
    auto ready_future=ready.get_future();
    auto first=notify(ready);
    executor.post(std::coroutine_handle<>(first.handle));
    if (ready_future.wait_for(2s)!=std::future_status::ready) {
        context.stop(); worker.join(); executor.on_work_finished(); return false;
    }
    // Give the guarded loop an opportunity to become idle before posting again.
    std::this_thread::sleep_for(50ms);
    std::promise<void> awakened;
    auto wake_future=awakened.get_future();
    auto wake=notify(awakened);
    executor.post(std::coroutine_handle<>(wake.handle));
    if (wake_future.wait_for(2s)!=std::future_status::ready) {
        context.stop(); worker.join(); executor.on_work_finished(); return false;
    }
    std::vector<std::thread> producers;
    for (int p=0; p<4; ++p) producers.emplace_back([&] {
        for (int i=0; i<250; ++i) {
            auto task=record(count,wrong_thread,executor);
            executor.post(std::coroutine_handle<>(task.handle));
        }
    });
    for (auto& producer : producers) producer.join();
    // Finishing the work guard lets run drain all already-posted continuations.
    executor.on_work_finished();
    worker.join();
    if (count!=1000 || wrong_thread) return false;

    // stop() leaves work queued. A restart must execute it before destruction.
    context.restart();
    executor.on_work_started();
    std::thread stopped_worker([&] { (void)context.run(); });
    context.stop();
    stopped_worker.join();
    auto task=record(count,wrong_thread,executor);
    executor.post(std::coroutine_handle<>(task.handle));
    executor.on_work_finished();
    if (count!=1000) return false;
    context.restart();
    std::thread drain([&] { (void)context.run(); });
    drain.join();
    if (count!=1001 || wrong_thread) return false;
    context.restart();
    std::atomic<unsigned> success=0, errors=0, wrong=0;
    capy::run_async(executor, [] {}, [&](std::exception_ptr error) noexcept {
        if (!executor.running_in_this_thread()) ++wrong;
        try { std::rethrow_exception(error); }
        catch (std::runtime_error const& e) {
            if (std::string_view(e.what())=="controlled task failure") ++errors;
        } catch (...) { ++wrong; }
    })(failing_task());
    capy::run_async(executor)(successful_task(success));
    std::thread failure_worker([&] { (void)context.run(); });
    failure_worker.join();
    return errors==1 && success==1 && wrong==0;
}

auto check_work_helpers(bool use_uring) -> bool {
    // 1. post_work: deferred (never inline), cross-thread move-only, and RAII cleanup on shutdown.
    {
        auto context = io::make_io_context(use_uring);
        auto ex = context.get_executor();
        bool inline_nested = false;
        bool nested_ran = false;
        bool outer_done = false;
        auto token = std::make_unique<int>(42);
        capy::post_work(ex, [&, p = std::move(token)]() mutable {
            if (*p != 42 || !ex.running_in_this_thread()) return;
            capy::post_work(ex, [&]() noexcept {
                nested_ran = true;
                if (!outer_done) inline_nested = true;
            });
            outer_done = true;
        });
        (void)context.run();
        if (!outer_done || !nested_ran || inline_nested) return false;
    }
    // 2. Unexecuted post_work destroys captured RAII guard when io_context tears down.
    {
        std::atomic<bool> destroyed{false};
        struct Guard {
            std::atomic<bool>* flag = nullptr;
            Guard() = default;
            explicit Guard(std::atomic<bool>& f) noexcept : flag(&f) {}
            Guard(Guard&& o) noexcept : flag(std::exchange(o.flag, nullptr)) {}
            Guard& operator=(Guard&& o) noexcept { if (this != &o) flag = std::exchange(o.flag, nullptr); return *this; }
            ~Guard() noexcept { if (flag) flag->store(true, std::memory_order_release); }
        };
        {
            auto context = io::make_io_context(use_uring);
            capy::post_work(context.get_executor(), [g = Guard{destroyed}]() mutable noexcept { (void)g; });
        }
        if (!destroyed.load(std::memory_order_acquire)) return false;
    }
    // 3. BoundWake: coalesced cross-thread notify, with_lock_and_notify, post_work, notify_and_close, and shutdown cleanup.
    {
        auto context = io::make_io_context(use_uring);
        auto wake = std::make_shared<capy::BoundWake<io::io_context>>();
        wake->attach(context);
        std::atomic<unsigned> wakeups{0};
        std::atomic<bool> done{false};
        std::atomic<bool> stop_loop{false};
        std::promise<void> entered;
        auto entered_f = entered.get_future();
        auto waiter = [&]() -> capy::task<> {
            bool signaled = false;
            while (!stop_loop.load(std::memory_order_acquire)) {
                wake->event().clear();
                if (!signaled) { signaled = true; entered.set_value(); }
                if (stop_loop.load(std::memory_order_acquire)) break;
                auto [ec] = co_await wake->event().wait();
                if (ec) break;
                wakeups.fetch_add(1, std::memory_order_acq_rel);
            }
            done.store(true, std::memory_order_release);
        };
        capy::run_async(context.get_executor())(waiter());
        std::thread worker([&] { (void)context.run(); });
        if (entered_f.wait_for(2s) != std::future_status::ready) {
            stop_loop.store(true, std::memory_order_release);
            wake->notify_and_close();
            worker.join();
            return false;
        }
        std::vector<std::thread> producers;
        for (int t = 0; t < 4; ++t) {
            producers.emplace_back([&] {
                for (int i = 0; i < 200; ++i) (void)wake->notify();
            });
        }
        for (auto& th : producers) th.join();
        std::promise<void> post_done;
        auto post_f = post_done.get_future();
        if (!wake->post_work([&]() noexcept { post_done.set_value(); })) {
            stop_loop.store(true, std::memory_order_release);
            wake->notify_and_close();
            worker.join();
            return false;
        }
        bool const post_ran = post_f.wait_for(2s) == std::future_status::ready;
        std::atomic<bool> locked_ran{false};
        if (!wake->with_lock_and_notify([&] { locked_ran.store(true, std::memory_order_release); return true; })) {
            stop_loop.store(true, std::memory_order_release);
            wake->notify_and_close();
            worker.join();
            return false;
        }
        stop_loop.store(true, std::memory_order_release);
        wake->notify_and_close();
        worker.join();
        if (!done.load(std::memory_order_acquire) || !post_ran ||
            !locked_ran.load(std::memory_order_acquire) || wakeups.load(std::memory_order_acquire) == 0) return false;
        if (wake->notify() || wake->post_work([] {})) return false;
        wake->attach_if_open(context);
        if (wake->notify()) return false;
    }
    // 4. BoundWake queued node cleanly releases keepalive on io_context destruction without running.
    {
        std::weak_ptr<capy::BoundWake<io::io_context>> weak;
        {
            auto context = io::make_io_context(use_uring);
            auto wake = std::make_shared<capy::BoundWake<io::io_context>>();
            weak = wake;
            wake->attach(context);
            if (!wake->notify()) return false;
            wake->close();
        }
        if (!weak.expired()) return false;
    }
    return true;
}

// A notification racing the step-to-wait transition must not be lost.
auto check_scheduler() -> bool {
    coro::AsyncLoop loop;
    for (unsigned attempt=0; attempt<3; ++attempt) {
        constexpr unsigned producers=4, burst=256;
        std::atomic<unsigned> queued{0};
        std::promise<void> ready, drained;
        auto entered=ready.get_future(), completed=drained.get_future();
        unsigned consumed=0;
        bool started=false;
        loop.start([&](std::stop_token) -> std::optional<coro::SchedulerClock::time_point> {
            if (!started) { started=true; ready.set_value(); }
            auto count=queued.exchange(0,std::memory_order_acquire);
            consumed+=count;
            if (count && consumed==producers*burst) drained.set_value();
            return coro::SchedulerClock::time_point::max();
        });
        if (entered.wait_for(2s)!=std::future_status::ready) { loop.stop(); return false; }
        {
            std::array<std::jthread,producers> workers;
            for (auto& worker : workers) worker=std::jthread([&] {
                for (unsigned i=0;i<burst;++i) {
                    queued.fetch_add(1,std::memory_order_release);
                    loop.notify();
                }
            });
        }
        bool ok=completed.wait_for(2s)==std::future_status::ready;
        loop.stop();
        if (!ok || consumed!=producers*burst || loop.running()) return false;
    }
    return true;
}

auto main() -> int {
    if (!check_scheduler()) return 3;
    if (!check(false) || !check_work_helpers(false)) return 1;
    if (io::has_uring && (!check(true) || !check_work_helpers(true))) return 2;
    std::println("Corosio cross-thread post, drain, restart, work_item helpers and task exception handling passed");
}
