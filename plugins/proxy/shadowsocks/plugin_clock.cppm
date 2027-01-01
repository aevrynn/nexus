export module plugin.shadowsocks.clock;
import std;
import plugin.shadowsocks.wire;

export namespace ss2022 {
    using Tick = std::int64_t;
    inline constexpr Id second_ns = 1'000'000'000;
    inline constexpr Id idle_ns = 62 * second_ns;

    struct Stamp {
        Tick mono;
        Id wall;
    };

    [[nodiscard]] constexpr auto elapsed(Tick later, Tick earlier) noexcept -> Id {
        return static_cast<Id>(later) - static_cast<Id>(earlier);
    }

    // A client association cannot recover after a clock rollback. The two
    // listener clocks retain history until the earlier exposure window has
    // elapsed on both clocks, including one second of rounding tolerance.
    class Clock {
        Stamp last_{}, anchor_{};
        std::optional<Stamp> recovery_;
        bool initialized_ = false;
        bool failed_ = false;

        [[nodiscard]] static auto lagging(Stamp now, Stamp start) noexcept -> bool {
            if (now.mono < start.mono || now.wall < start.wall) return true;
            auto seconds = elapsed(now.mono, start.mono) / second_ns;
            return seconds && seconds - 1 > now.wall - start.wall;
        }

    public:
        enum class Role { stream, client, server };

        [[nodiscard]] auto advance(this Clock& self, Stamp now, Role role) noexcept -> Result<void> {
            auto reversed = [&] {
                if (role == Role::client) self.failed_ = true;
                return std::unexpected(Error::reversed);
            };
            if (self.failed_) return reversed();
            if (!self.initialized_) {
                self.anchor_ = now;
                self.initialized_ = true;
            } else {
                if (now.mono < self.last_.mono) return reversed();
                auto floor = role == Role::stream ? self.anchor_.wall : self.last_.wall;
                if (lagging(now, self.anchor_) || now.wall < floor) {
                    if (role == Role::client) return reversed();
                    if (!self.recovery_ || lagging(now, *self.recovery_)) {
                        self.recovery_ = now;
                        return reversed();
                    }
                    if (elapsed(now.mono, self.recovery_->mono) < idle_ns ||
                        now.wall - self.recovery_->wall < 62 || now.wall < floor || now.wall - floor < 62)
                        return reversed();
                    self.anchor_ = now;
                } else if (now.wall - self.anchor_.wall > elapsed(now.mono, self.anchor_.mono) / second_ns) {
                    self.anchor_ = now;
                }
                self.recovery_.reset();
            }
            self.last_ = now;
            return {};
        }

        [[nodiscard]] auto anchor(this Clock const& self) noexcept -> Stamp { return self.anchor_; }
        [[nodiscard]] auto latest(this Clock const& self) noexcept -> Tick { return self.last_.mono; }
        auto observe(this Clock& self, Tick tick) noexcept -> void {
            self.last_.mono = std::max(self.last_.mono, tick);
        }
    };

    // Shards usually observe the same wall second. Readers can then
    // validate a sample without taking the lock for the shared anchor.
    class SaltClock {
        std::mutex mutex_;
        Clock clock_;
        std::atomic<Id> sequence_{}, wall_{};
        std::atomic<Tick> first_{}, limit_{};
        // Upper bits identify the published epoch. The low word holds
        // the latest nanosecond offset observed within that epoch.
        alignas(64) std::atomic<Id> high_{};

        auto fold(this SaltClock& self, Id high) noexcept -> void {
            if (high) self.clock_.observe(self.first_.load(std::memory_order_relaxed) +
                                         static_cast<std::uint32_t>(high));
        }

        auto publish(this SaltClock& self, Stamp now) noexcept -> void {
            auto anchor = self.clock_.anchor();
            auto delta = now.wall - anchor.wall;
            if (delta > second_ns) return;
            auto span = static_cast<Tick>((delta + 2) * second_ns);
            if (anchor.mono > std::numeric_limits<Tick>::max() - span) return;
            auto limit = anchor.mono + span;
            if (limit <= now.mono) return;
            if (elapsed(limit, now.mono) > std::numeric_limits<std::uint32_t>::max())
                limit = now.mono + std::numeric_limits<std::uint32_t>::max();
            auto sequence = self.sequence_.load(std::memory_order_relaxed);
            auto next = sequence + 2;
            if (!static_cast<std::uint32_t>(next >> 1)) next += 2;
            self.sequence_.store(sequence + 1, std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_release);
            self.first_.store(now.mono, std::memory_order_relaxed);
            self.limit_.store(limit, std::memory_order_relaxed);
            self.wall_.store(now.wall, std::memory_order_relaxed);
            self.high_.store((next >> 1) << 32, std::memory_order_release);
            self.sequence_.store(next, std::memory_order_release);
        }

        [[nodiscard]] auto fast(this SaltClock& self, Stamp now) noexcept -> std::optional<Tick> {
            auto sequence = self.sequence_.load(std::memory_order_acquire);
            if (!sequence || (sequence & 1)) return {};
            auto first = self.first_.load(std::memory_order_relaxed);
            auto limit = self.limit_.load(std::memory_order_relaxed);
            auto wall = self.wall_.load(std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_acquire);
            if (self.sequence_.load(std::memory_order_relaxed) != sequence ||
                now.wall != wall || now.mono < first || now.mono >= limit) return {};
            auto epoch = static_cast<std::uint32_t>(sequence >> 1);
            auto old = self.high_.load(std::memory_order_acquire);
            if ((old >> 32) != epoch) return {};
            auto target = (static_cast<Id>(epoch) << 32) | elapsed(now.mono, first);
            // A delayed worker must resample under the mutex. Only a new
            // valid sample can distinguish that case from a clock rollback.
            if (target < old) return {};
            if (target == old) return now.mono;
            // Suppress cache line traffic for samples in the same 250 us.
            if (target - old < 250'000 ||
                self.high_.compare_exchange_strong(old, target, std::memory_order_acq_rel)) return now.mono;
            if ((old >> 32) != epoch || target < old) return {};
            return now.mono;
        }

    public:
        [[nodiscard]] auto admit(this SaltClock& self, Stamp now, Id timestamp, auto&& sample) -> Result<Tick> {
            if (!timely(now.wall, timestamp)) return std::unexpected(Error::timestamp);
            if (auto tick = self.fast(now)) return *tick;
            std::lock_guard lock(self.mutex_);
            self.fold(self.high_.exchange(0, std::memory_order_acq_rel));
            auto fresh = sample();
            if (!fresh) return std::unexpected(fresh.error());
            if (!timely(fresh->wall, timestamp)) return std::unexpected(Error::timestamp);
            auto status = self.clock_.advance(*fresh, Clock::Role::stream);
            if (!status) return std::unexpected(status.error());
            self.publish(*fresh);
            return fresh->mono;
        }

        [[nodiscard]] auto latest(this SaltClock& self) -> Tick {
            std::lock_guard lock(self.mutex_);
            self.fold(self.high_.load(std::memory_order_acquire));
            return self.clock_.latest();
        }
    };
}
