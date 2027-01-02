export module platform.wall_clock;
import std;

export namespace platform {
    // One instance per forwarding runtime with an authorized clock service.
    // Readers observe the expiry and offset from the same atomic sample.
    class WallClock {
        std::atomic<std::uint64_t> sample_{0};
    public:
        static constexpr std::int32_t max_offset_ms = 3'600'000;
        static constexpr std::uint32_t max_valid_ms = 172'800'000;

        [[nodiscard]] auto publish(std::int32_t offset_ms, std::uint32_t valid_ms) noexcept -> bool;
        auto clear() noexcept -> void { sample_.store(0, std::memory_order_relaxed); }
        [[nodiscard]] static auto seconds(WallClock const* clock = nullptr) noexcept -> std::int64_t;
        [[nodiscard]] static auto seconds(WallClock const*, std::chrono::steady_clock::time_point now) noexcept -> std::int64_t;
    };

}
