export module relay.session_quota;
import std;
export namespace relay {
    class SessionQuota {
        // Low 32 bits track global reserved slots (active Leases + shard-cached free tokens),
        // bit 32 is kClosingBit (set by the final owner before draining shards), and bits 33..63
        // track SessionQuota owner count so Leases safely outlive temporary quotas with zero
        // std::shared_ptr refcount bouncing.
        struct alignas(64) State {
            static constexpr std::uint64_t kUsedMask = 0xffffffffull;
            static constexpr std::uint64_t kMaxUsed = 0xffffff00ull;
            static constexpr std::uint64_t kClosingBit = std::uint64_t{1} << 32;
            static constexpr std::uint64_t kOwnerUnit = std::uint64_t{1} << 33;
            static constexpr std::size_t kShards = 32;
            static constexpr std::size_t kShardThreshold = 64;
            static constexpr std::uint32_t kMaxLocalFree = 64;

            static_assert((kUsedMask & kClosingBit) == 0);
            static_assert(((kUsedMask | kClosingBit) & (kOwnerUnit - 1)) == (kUsedMask | kClosingBit));

            struct alignas(64) Shard {
                // Bit 31: closed (owner count reached 0); bit 30: sharding disabled (multi-limit).
                // Bits 0..29: cached local_free token count already accounted in global `counts`.
                static constexpr std::uint32_t kClosedBit = std::uint32_t{1} << 31;
                static constexpr std::uint32_t kDisabledBit = std::uint32_t{1} << 30;
                static constexpr std::uint32_t kStopMask = kClosedBit | kDisabledBit;
                static constexpr std::uint32_t kCountMask = ~kStopMask;
                std::atomic<std::uint32_t> state{0};
            };

            alignas(64) std::atomic<std::uint64_t> counts{kOwnerUnit};
            alignas(64) std::atomic<std::uint64_t> active_cap{0};
            // 0 = sharded, 1 = draining shards into counts, 2 = fully disabled.
            std::atomic<std::uint8_t> disable_state{0};
            std::array<Shard, kShards> shards{};

            explicit State(std::size_t initial_limit) noexcept
                : active_cap(std::min<std::uint64_t>(initial_limit, kMaxUsed)) {}
        };
        State* state_ = nullptr;
        std::size_t limit_ = 0;
        static auto thread_shard() noexcept -> std::size_t;
        static auto try_pop_shard(State::Shard& shard) noexcept -> bool;
        static auto disable_sharding(State* state) noexcept -> void;
        static auto add_owner(State* state) noexcept -> void;
        static auto release_owner(State* state) noexcept -> void;
    public:
        class Lease {
            friend class SessionQuota;
            State* state_ = nullptr;
            std::size_t limit_ = 0;
            explicit Lease(State* state, std::size_t maximum) noexcept;
            static auto acquire(State* state, std::size_t maximum) noexcept -> std::optional<Lease>;
            auto release() noexcept -> void;
        public:
            Lease(Lease const&) = delete;
            auto operator=(Lease const&) -> Lease& = delete;
            Lease(Lease&& other) noexcept;
            auto operator=(Lease&& other) noexcept -> Lease&;
            ~Lease();
            // A multiplexed child shares its transport owner's process-wide
            // limit. No separate heap owner or worker-local quota is created.
            [[nodiscard]] auto try_acquire() const noexcept -> std::optional<Lease>;
        };
        explicit SessionQuota(std::size_t limit);
        SessionQuota(SessionQuota const& other) noexcept;
        SessionQuota(SessionQuota&& other) noexcept;
        auto operator=(SessionQuota const& other) noexcept -> SessionQuota&;
        auto operator=(SessionQuota&& other) noexcept -> SessionQuota&;
        ~SessionQuota();
        [[nodiscard]] auto try_acquire() const noexcept -> std::optional<Lease>;
        [[nodiscard]] auto used() const noexcept -> std::size_t;
        [[nodiscard]] auto limit() const noexcept -> std::size_t { return limit_; }
        // A published listener can apply a new limit while old leases stay charged.
        [[nodiscard]] auto with_limit(std::size_t maximum) const noexcept -> SessionQuota;
    };
}

module :private;

namespace relay {
    auto SessionQuota::thread_shard() noexcept -> std::size_t {
        static std::atomic<std::size_t> next_tid{0};
        thread_local std::size_t const tl_shard =
            next_tid.fetch_add(1, std::memory_order_relaxed) & (State::kShards - 1);
        return tl_shard;
    }

    auto SessionQuota::try_pop_shard(State::Shard& shard) noexcept -> bool {
        auto cur = shard.state.load(std::memory_order_acquire);
        while ((cur & State::Shard::kStopMask) == 0 && (cur & State::Shard::kCountMask) > 0) {
            if (shard.state.compare_exchange_weak(
                    cur, cur - 1, std::memory_order_acquire, std::memory_order_acquire)) {
                return true;
            }
        }
        return false;
    }

    auto SessionQuota::disable_sharding(State* state) noexcept -> void {
        if (!state) return;
        std::uint8_t expected = 0;
        if (!state->disable_state.compare_exchange_strong(
                expected, 1, std::memory_order_acq_rel, std::memory_order_acquire)) {
            while (state->disable_state.load(std::memory_order_acquire) != 2) {
                std::this_thread::yield();
            }
            return;
        }
        std::uint64_t drained = 0;
        for (auto& shard : state->shards) {
            auto cur = shard.state.load(std::memory_order_acquire);
            for (;;) {
                auto const count = cur & State::Shard::kCountMask;
                auto const next = (cur & ~State::Shard::kCountMask) | State::Shard::kDisabledBit;
                if (cur == next) break;
                if (shard.state.compare_exchange_weak(
                        cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                    drained += count;
                    break;
                }
            }
        }
        if (drained) {
            state->counts.fetch_sub(drained, std::memory_order_acq_rel);
        }
        state->disable_state.store(2, std::memory_order_release);
    }

    auto SessionQuota::add_owner(State* state) noexcept -> void {
        if (state) state->counts.fetch_add(State::kOwnerUnit, std::memory_order_relaxed);
    }

    auto SessionQuota::release_owner(State* state) noexcept -> void {
        if (!state) return;
        auto cur = state->counts.load(std::memory_order_acquire);
        for (;;) {
            auto const owners = cur >> 33;
            if (owners > 1) {
                if (state->counts.compare_exchange_weak(
                        cur, cur - State::kOwnerUnit,
                        std::memory_order_acq_rel, std::memory_order_acquire)) {
                    return;
                }
                continue;
            }
            if ((cur & State::kUsedMask) == 0) {
                if (state->counts.compare_exchange_weak(
                        cur, 0, std::memory_order_acq_rel, std::memory_order_acquire)) {
                    delete state;
                    return;
                }
                continue;
            }
            // Keep our kOwnerUnit reference alive while closing & draining all shards so no
            // concurrent Lease::release() can delete `state` until we finish.
            if (state->counts.compare_exchange_weak(
                    cur, cur | State::kClosingBit,
                    std::memory_order_acq_rel, std::memory_order_acquire)) {
                break;
            }
        }
        std::uint64_t drained = 0;
        for (auto& shard : state->shards) {
            auto const old = shard.state.exchange(State::Shard::kClosedBit, std::memory_order_acq_rel);
            drained += (old & State::Shard::kCountMask);
        }
        auto const delta = State::kOwnerUnit + drained;
        auto const prev = state->counts.fetch_sub(delta, std::memory_order_acq_rel);
        if (prev - delta == State::kClosingBit) delete state;
    }

    SessionQuota::Lease::Lease(State* state, std::size_t maximum) noexcept
        : state_(state), limit_(maximum) {}

    auto SessionQuota::Lease::acquire(State* state, std::size_t maximum) noexcept -> std::optional<Lease> {
        if (!state || !maximum) return {};
        auto const cap = std::min<std::uint64_t>(maximum, State::kMaxUsed);
        if (cap >= State::kShardThreshold &&
            state->disable_state.load(std::memory_order_acquire) == 0) {
            auto const home = thread_shard();
            if (try_pop_shard(state->shards[home])) {
                return Lease(state, maximum);
            }

            // Reserve one permit globally so no unpublished spare tokens can cause
            // another worker to see false exhaustion below cap.
            auto cur = state->counts.load(std::memory_order_acquire);
            while ((cur & State::kClosingBit) == 0 && (cur & State::kUsedMask) < cap) {
                if (state->counts.compare_exchange_weak(
                        cur, cur + 1, std::memory_order_acq_rel, std::memory_order_acquire)) {
                    return Lease(state, maximum);
                }
            }

            if ((cur & State::kClosingBit) == 0) {
                // Global reserved reached cap; steal a cached token from any shard before rejecting.
                for (std::size_t off = 0; off < State::kShards; ++off) {
                    if (try_pop_shard(state->shards[(home + off) & (State::kShards - 1)])) {
                        return Lease(state, maximum);
                    }
                }
            }
        }

        for (;;) {
            auto const ds_before = state->disable_state.load(std::memory_order_acquire);
            auto cur = state->counts.load(std::memory_order_acquire);
            while ((cur & State::kUsedMask) < cap) {
                if (state->counts.compare_exchange_weak(
                        cur, cur + 1, std::memory_order_acq_rel, std::memory_order_acquire)) {
                    return Lease(state, maximum);
                }
            }
            auto const ds_after = state->disable_state.load(std::memory_order_acquire);
            if (ds_after == 1) {
                std::this_thread::yield();
                continue;
            }
            if (ds_after != ds_before) continue;
            return {};
        }
    }

    auto SessionQuota::Lease::release() noexcept -> void {
        auto* state = std::exchange(state_, nullptr);
        if (!state) return;
        if (limit_ >= State::kShardThreshold) {
            auto& shard_atom = state->shards[thread_shard()].state;
            auto cur = shard_atom.load(std::memory_order_relaxed);
            while ((cur & State::Shard::kStopMask) == 0 &&
                   (cur & State::Shard::kCountMask) < State::kMaxLocalFree) {
                if (shard_atom.compare_exchange_weak(
                        cur, cur + 1, std::memory_order_release, std::memory_order_relaxed)) {
                    return;
                }
            }
        }
        auto const prev = state->counts.fetch_sub(1, std::memory_order_acq_rel);
        if (prev == (State::kClosingBit | 1)) delete state;
    }

    SessionQuota::Lease::Lease(Lease&& other) noexcept
        : state_(std::exchange(other.state_, nullptr)), limit_(other.limit_) {}

    auto SessionQuota::Lease::operator=(Lease&& other) noexcept -> Lease& {
        if (this != &other) {
            release();
            state_ = std::exchange(other.state_, nullptr);
            limit_ = other.limit_;
        }
        return *this;
    }

    SessionQuota::Lease::~Lease() { release(); }

    auto SessionQuota::Lease::try_acquire() const noexcept -> std::optional<Lease> {
        return acquire(state_, limit_);
    }

    SessionQuota::SessionQuota(std::size_t limit) : state_(new State(limit)), limit_(limit) {}

    SessionQuota::SessionQuota(SessionQuota const& other) noexcept
        : state_(other.state_), limit_(other.limit_) {
        add_owner(state_);
    }

    SessionQuota::SessionQuota(SessionQuota&& other) noexcept
        : state_(std::exchange(other.state_, nullptr)), limit_(other.limit_) {}

    auto SessionQuota::operator=(SessionQuota const& other) noexcept -> SessionQuota& {
        if (this != &other) {
            add_owner(other.state_);
            release_owner(state_);
            state_ = other.state_;
            limit_ = other.limit_;
        }
        return *this;
    }

    auto SessionQuota::operator=(SessionQuota&& other) noexcept -> SessionQuota& {
        if (this != &other) {
            release_owner(state_);
            state_ = std::exchange(other.state_, nullptr);
            limit_ = other.limit_;
        }
        return *this;
    }

    SessionQuota::~SessionQuota() { release_owner(state_); }

    auto SessionQuota::with_limit(std::size_t maximum) const noexcept -> SessionQuota {
        auto quota = *this;
        quota.limit_ = maximum;
        if (state_ && maximum > 0) {
            auto const new_cap = std::min<std::uint64_t>(maximum, State::kMaxUsed);
            auto cur_cap = state_->active_cap.load(std::memory_order_acquire);
            if (cur_cap == 0) {
                if (!state_->active_cap.compare_exchange_strong(
                        cur_cap, new_cap, std::memory_order_acq_rel, std::memory_order_acquire) &&
                    cur_cap != new_cap) {
                    disable_sharding(state_);
                }
            } else if (cur_cap != new_cap) {
                disable_sharding(state_);
            }
        }
        return quota;
    }

    auto SessionQuota::try_acquire() const noexcept -> std::optional<Lease> {
        return Lease::acquire(state_, limit_);
    }

    auto SessionQuota::used() const noexcept -> std::size_t {
        if (!state_) return 0;
        auto const reserved = state_->counts.load(std::memory_order_acquire) & State::kUsedMask;
        if (reserved == 0) return 0;
        std::uint64_t cached = 0;
        for (auto const& shard : state_->shards) {
            cached += shard.state.load(std::memory_order_acquire) & State::Shard::kCountMask;
        }
        return reserved > cached ? static_cast<std::size_t>(reserved - cached) : std::size_t{0};
    }
}
