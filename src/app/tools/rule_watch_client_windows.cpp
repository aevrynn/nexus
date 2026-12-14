module cli.rule_watch_client;
import std;
import capy;
import corosio;

namespace cli::rule_fetch_detail {
    auto wait_watch_interval(WatchState& watch, std::chrono::steady_clock::time_point next) -> void {
        if (interrupted.load(std::memory_order_acquire) || std::chrono::steady_clock::now() >= next) return;
        auto run_on = [](corosio::io_context& ctx, std::chrono::steady_clock::time_point dl) {
            bool done = false;
            auto waiter = [](std::chrono::steady_clock::time_point target) -> capy::task<> {
                while (!interrupted.load(std::memory_order_acquire)) {
                    auto const now = std::chrono::steady_clock::now();
                    if (now >= target) co_return;
                    auto [ec] = co_await corosio::delay(std::min(target, now + std::chrono::milliseconds(50)));
                    if (ec) co_return;
                }
            };
            ctx.restart();
            capy::run_async(ctx.get_executor(),
                [&]() noexcept { done = true; ctx.stop(); },
                [&](std::exception_ptr) noexcept { done = true; ctx.stop(); })(waiter(dl));
            while (!done) {
                if (ctx.stopped()) ctx.restart();
                if (!ctx.run() && !ctx.stopped()) break;
            }
        };
        if (watch.client) {
            run_on(watch.client->executor(), next);
            return;
        }
        auto local_io = corosio::make_io_context(false);
        run_on(local_io, next);
    }
}
