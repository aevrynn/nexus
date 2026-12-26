export module cli.dir_watcher;
import std;
import capy;
import corosio;
import functional;

export namespace cli {
    // Run on the existing watcher worker. One context owns the descriptor and
    // debounce timer for the worker's entire lifetime.
    class DirWatcher {
        using Interval = functional::function_ref<long long()>;
        using Check = functional::function_ref<void()>;
        static auto watch(std::span<std::string const> paths, std::stop_token stop,
                          Interval next, Check check, corosio::io_context& io) -> capy::task<>;
        static auto fallback(std::stop_token stop, Interval next, Check check) -> capy::task<> {
            while (!stop.stop_requested()) {
                auto [error] = co_await corosio::delay(std::chrono::milliseconds(std::max(10LL, next())));
                if (error || stop.stop_requested()) co_return;
                check();
            }
        }

    public:
        static auto run(std::span<std::string const> paths, std::stop_token stop, Interval next, Check check) -> void {
            if (stop.stop_requested()) return;
            auto io = corosio::make_io_context(false);
            capy::run_async(io.get_executor(), stop, [] {}, [](std::exception_ptr) noexcept {})(
                watch(paths, stop, next, check, io));
            io.run();
        }
    };
}
