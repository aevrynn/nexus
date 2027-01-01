export module platform.network_state:backend;
import std;

export namespace platform::network::detail {
    struct MonitorBackend {
        bool active = false;
        std::uint64_t observed = 0;

        // A path change reaches every monitor, including the TCP dial cache.
        // Each monitor reads its own snapshot on its owning thread.
        inline static std::atomic<std::uint64_t> generation{1};
        static auto notify_host_change() noexcept -> void {
            generation.fetch_add(1, std::memory_order_release);
        }
    };
}
