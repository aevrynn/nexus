module platform.wall_clock;
import std;

namespace platform {
    namespace {
        // Bias the signed millisecond offset into 23 bits. The remaining 41
        // bits hold a steady-clock deadline in milliseconds (over 69 years).
        constexpr unsigned offset_bits = 23;
        constexpr std::uint64_t offset_mask = (std::uint64_t{1} << offset_bits) - 1;

        auto steady_ms() noexcept -> std::int64_t {
            using namespace std::chrono;
            return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
        }

        auto system_ms() noexcept -> std::int64_t {
            using namespace std::chrono;
            return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
        }
    }

    auto WallClock::publish(std::int32_t offset, std::uint32_t valid) noexcept -> bool {
        if (offset < -max_offset_ms || offset > max_offset_ms || valid > max_valid_ms) return false;
        if (!offset) {
            clear();
            return true;
        }
        auto now = steady_ms();
        constexpr auto max_deadline = std::numeric_limits<std::uint64_t>::max() >> offset_bits;
        if (!valid || now < 0 || static_cast<std::uint64_t>(now) > max_deadline - valid) return false;
        auto until = static_cast<std::uint64_t>(now) + valid;
        sample_.store((until << offset_bits) | static_cast<std::uint64_t>(offset + max_offset_ms),
                      std::memory_order_relaxed);
        return true;
    }

    auto WallClock::seconds(WallClock const* clock) noexcept -> std::int64_t {
        return seconds(clock, std::chrono::steady_clock::time_point::min());
    }

    auto WallClock::seconds(WallClock const* clock, std::chrono::steady_clock::time_point steady) noexcept -> std::int64_t {
        auto now = system_ms();
        if (clock) {
            auto sample = clock->sample_.load(std::memory_order_relaxed);
            if (sample) {
                using namespace std::chrono;
                auto ticks = steady == steady_clock::time_point::min() ? steady_ms() :
                    duration_cast<milliseconds>(steady.time_since_epoch()).count();
                if (static_cast<std::uint64_t>(ticks) < (sample >> offset_bits))
                    now += static_cast<std::int64_t>(sample & offset_mask) - max_offset_ms;
            }
        }
        return now >= 0 ? now / 1000 : -1;
    }
}
