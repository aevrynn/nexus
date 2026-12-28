module net.tcp_connect;

import std;
import platform.network_state;

namespace net::detail {
    namespace {
        // Used only for callers without an explicit interface selector. Monitor already
        // publishes immutable snapshots, so readers need no second cache or mutex.
        class SnapshotCache {
            platform::network::Monitor monitor_;
            std::atomic<std::int64_t> last_request_ms_;
            std::atomic<bool> requested_{true};
            std::jthread worker_;

            void wake() noexcept {
                requested_.store(true, std::memory_order_release);
                requested_.notify_one();
            }

            void run(std::stop_token stop) noexcept {
                using namespace std::chrono_literals;
                for (;;) {
                    requested_.wait(false, std::memory_order_acquire);
                    requested_.store(false, std::memory_order_relaxed);
                    if (stop.stop_requested()) return;
                    try {
                        auto const now = platform::network::Clock::now();
                        if (!monitor_.started()) (void)monitor_.start(now + 20ms);
                        else (void)monitor_.poll(now + 5ms);
                    } catch (...) {
                        monitor_.stop();
                    }
                }
            }

        public:
            explicit SnapshotCache(std::int64_t now_ms)
                : last_request_ms_(now_ms), worker_([this](std::stop_token stop) { run(stop); }) {}

            ~SnapshotCache() {
                worker_.request_stop();
                wake(); // worker_ joins before the monitor and wake flag are destroyed.
            }

            [[nodiscard]] auto get(std::int64_t now_ms) noexcept
                -> std::shared_ptr<platform::network::Snapshot const> {
                auto prior = last_request_ms_.load(std::memory_order_relaxed);
                if (now_ms - prior >= 2000 &&
                    last_request_ms_.compare_exchange_strong(prior, now_ms, std::memory_order_relaxed))
                    wake();
                return monitor_.get();
            }
        };
    }

    auto cached_network_snapshot(std::int64_t now_ms) noexcept
        -> std::shared_ptr<platform::network::Snapshot const> {
        try {
            static SnapshotCache cache(now_ms);
            return cache.get(now_ms);
        } catch (...) {
            return {};
        }
    }
}
