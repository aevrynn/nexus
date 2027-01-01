// Worker-owned child tasks, connection reaping and direct TCP buffers.
export module relay:relay_pool;
import std;
import capy;
import corosio;
import :types;

namespace relay {
    // A session stops accepting and cancels its children before joining.
    // Drain independently of the parent's already-canceled stop token.
    class StreamTasks {
        std::size_t active_=0;
        capy::async_event idle_;
        auto finish() noexcept -> void {
            if (--active_==0) idle_.set();
        }
        auto wait_idle() -> capy::task<> {
            idle_.clear();
            if (active_) (void)co_await idle_.wait();
        }
    public:
        auto start(corosio::io_context& context, capy::task<> child, std::stop_token token = {}) -> void {
            ++active_;
            try {
                capy::run_async(context.get_executor(), std::move(token),
                    [this]() noexcept { finish(); },
                    [this](std::exception_ptr) noexcept { finish(); })(std::move(child));
            } catch (...) {
                finish();
                throw;
            }
        }
        [[nodiscard]] auto active() const noexcept -> bool { return active_!=0; }
        auto drain() { return capy::run(std::stop_token{})(wait_idle()); }
    };

    // All methods run on the pool executor. Only populated pools need a timer.
    class PoolReaper {
        capy::async_event wake_;
        bool active_=false, stopped_=false;
        // One state machine for every pool. Inspect the concrete pool only
        // at startup, when the first connection arrives or when idle time expires.
        using Deadline = std::optional<Clock::time_point>;
        using Inspect = Deadline (*)(void*, bool);
        auto run(void* owner,Inspect inspect) -> capy::task<> {
            struct Done { bool& flag; ~Done() { flag=false; } } done{active_};
            bool expired=false;
            while (!stopped_) {
                wake_.clear();
                auto deadline = inspect(owner, std::exchange(expired, false));
                if (stopped_) break;
                if (!deadline) {
                    if (auto [ec]=co_await wake_.wait(); ec) break;
                    continue;
                }
                auto [ec] = co_await corosio::timeout(wake_.wait(), *deadline);
                if (stopped_ || (ec && ec!=capy::cond::timeout)) break;
                expired=ec==capy::cond::timeout;
            }
        }
    public:
        template<class Pool>
        auto start(corosio::io_context& context,Pool& pool) -> void {
            if (active_ || stopped_) return;
            auto task = run(&pool, [](void* owner, bool expired) -> Deadline {
                auto& value=*static_cast<Pool*>(owner);
                if (expired) value.reap(Clock::now());
                if (!value.size()) return {};
                auto const now = Clock::now();
                // Expiry-ordered pools can schedule their first deadline.
                // Clamp stale deadlines so a retiring entry cannot spin.
                if constexpr (requires { { value.next_reap() } -> std::same_as<Clock::time_point>; })
                    return std::max(now + std::chrono::milliseconds(1), value.next_reap());
                return now + std::chrono::seconds(10);
            });
            active_=true;
            try {
                capy::run_async(context.get_executor(), [] {}, [this](std::exception_ptr) noexcept {
                    active_=false;
                })(std::move(task));
            } catch (...) {
                active_=false;
                throw;
            }
        }
        auto added(std::size_t count) noexcept -> void { if (count==1) wake_.set(); }
        auto stop() noexcept -> void { stopped_=true; wake_.set(); }
        [[nodiscard]] auto active() const noexcept -> bool { return active_; }
    };

    class DirectBufferPool {
    public:
        static constexpr std::size_t kBufferSize = NEXUS_RELAY_DIRECT_BUF_BYTES;
        static constexpr std::size_t kMaxBuffers = NEXUS_RELAY_DIRECT_POOL_CAP;
        static constexpr auto kIdleTtl = std::chrono::milliseconds(500);

        class Lease {
            DirectBufferPool* pool_ = nullptr;
            std::unique_ptr<std::uint8_t[]> data_;
        public:
            Lease() noexcept = default;
            Lease(DirectBufferPool* pool, std::unique_ptr<std::uint8_t[]> data) noexcept
                : pool_(pool), data_(std::move(data)) {}
            Lease(Lease const&) = delete;
            auto operator=(Lease const&) -> Lease& = delete;
            Lease(Lease&& other) noexcept
                : pool_(std::exchange(other.pool_, nullptr)), data_(std::move(other.data_)) {}
            auto operator=(Lease&& other) noexcept -> Lease& {
                if (this != &other) {
                    reset();
                    pool_ = std::exchange(other.pool_, nullptr);
                    data_ = std::move(other.data_);
                }
                return *this;
            }
            ~Lease() { reset(); }
            auto reset() noexcept -> void {
                if (data_) {
                    if (pool_) pool_->release(std::move(data_));
                    else data_.reset();
                }
                pool_ = nullptr;
            }
            explicit operator bool() const noexcept { return static_cast<bool>(data_); }
            auto data() noexcept -> std::uint8_t* { return data_.get(); }
            static constexpr auto size() noexcept -> std::size_t { return kBufferSize; }
        };

    private:
        struct Entry {
            std::unique_ptr<std::uint8_t[]> data;
            Clock::time_point idle_since{};
        };
        std::vector<Entry> free_;
        std::size_t in_use_ = 0;

        auto release(std::unique_ptr<std::uint8_t[]> data) noexcept -> void {
            if (in_use_) --in_use_;
            if (free_.size() < kMaxBuffers) {
                try {
                    free_.push_back({std::move(data), Clock::now()});
                    return;
                } catch (...) {}
            }
        }

    public:
        DirectBufferPool() = default;
        DirectBufferPool(DirectBufferPool const&) = delete;
        auto operator=(DirectBufferPool const&) -> DirectBufferPool& = delete;

        auto try_acquire() noexcept -> Lease {
            if (!free_.empty()) {
                auto data = std::move(free_.back().data);
                free_.pop_back();
                ++in_use_;
                return Lease(this, std::move(data));
            }
            if (in_use_ >= kMaxBuffers) return {};
            auto data = std::unique_ptr<std::uint8_t[]>(new (std::nothrow) std::uint8_t[kBufferSize]);
            if (!data) return {};
            ++in_use_;
            return Lease(this, std::move(data));
        }

        auto reap(Clock::time_point now) noexcept -> void {
            // Releases append in steady-clock order and acquisitions pop the back.
            auto first_live = std::ranges::find_if(free_, [now](Entry const& entry) {
                return now - entry.idle_since < kIdleTtl;
            });
            if (first_live != free_.begin()) free_.erase(free_.begin(), first_live);
        }

        auto clear() noexcept -> void {
            free_.clear();
        }
        [[nodiscard]] auto has_idle() const noexcept -> bool { return !free_.empty(); }
    };

    class SplicePipePool {
    public:
        static constexpr std::size_t kTargetPipeSize = 1024 * 1024;
        static constexpr std::size_t kFallbackPipeSize = 256 * 1024;
        static constexpr std::size_t kMaxIdlePipes = 4;
        static constexpr auto kIdleTtl = std::chrono::milliseconds(500);

        struct Pipe {
            int fd[2]{-1, -1};
            std::size_t capacity = 64 * 1024;
            [[nodiscard]] auto valid() const noexcept -> bool { return fd[0] >= 0 && fd[1] >= 0; }
        };

    private:
        struct Entry {
            Pipe pipe;
            Clock::time_point idle_since{};
        };
        std::vector<Entry> free_;

    public:
        SplicePipePool() = default;
        SplicePipePool(SplicePipePool const&) = delete;
        auto operator=(SplicePipePool const&) -> SplicePipePool& = delete;
        ~SplicePipePool() { clear(); }

        auto acquire() noexcept -> Pipe;
        auto release(Pipe pipe, bool clean, std::size_t max_cached, Clock::time_point now) noexcept -> void;
        auto reap(Clock::time_point now) noexcept -> void;
        auto clear() noexcept -> void;
        [[nodiscard]] auto has_idle() const noexcept -> bool { return !free_.empty(); }
    };

    // Under the profile lock, finish any vector growth before starting
    // asynchronous work. Retired entries are reusable without allocation.
    template<class Workers, class Worker, class Start>
    auto start_profile_worker(Workers& slots, Worker worker, Start start) -> void {
        auto const it = std::ranges::find_if(slots, [](auto const& entry) { return !entry; });
        bool const append = it == slots.end();
        auto& destination = append ? slots.emplace_back() : *it;
        try { start(*worker); }
        catch (...) {
            if (append) slots.pop_back();
            throw;
        }
        destination = std::move(worker);
    }

    // Monotonic profile ID + epoch for lock-free thread-local worker lookup caches.
    struct WorkerEpoch {
        static auto next_id() noexcept -> std::uint64_t {
            static std::atomic<std::uint64_t> counter{1};
            return counter.fetch_add(1, std::memory_order_relaxed);
        }
        std::uint64_t id = next_id();
        std::atomic<std::uint64_t> epoch{1};
        [[nodiscard]] auto load() const noexcept -> std::uint64_t {
            return epoch.load(std::memory_order_acquire);
        }
        [[nodiscard]] auto load_locked() const noexcept -> std::uint64_t {
            return epoch.load(std::memory_order_relaxed);
        }
        auto bump() noexcept -> std::uint64_t {
            return epoch.fetch_add(1, std::memory_order_release) + 1;
        }
    };

    // Lock-free 4-slot thread_local lookup cache for non-owning Worker* (caches nullptr too).
    template<class Worker, class Key = int, class SlowFind>
    auto cached_worker_ptr(WorkerEpoch const& we, std::mutex& mu, void const* ctx, Key key,
        SlowFind&& slow_find) noexcept -> Worker* {
        struct Slot {
            std::uint64_t id = 0, epoch = 0;
            void const* ctx = nullptr;
            Key key{};
            Worker* worker = nullptr;
        };
        thread_local std::array<Slot, 4> cache{};
        thread_local std::size_t next_slot = 0;
        auto const ep = we.load();
        for (auto const& s : cache)
            if (s.id == we.id && s.epoch == ep && s.ctx == ctx && s.key == key) return s.worker;
        Worker* found = nullptr;
        std::uint64_t locked_ep = 0;
        {
            std::lock_guard lock(mu);
            locked_ep = we.load_locked();
            found = slow_find();
        }
        cache[next_slot++ & 3u] = Slot{we.id, locked_ep, ctx, key, found};
        return found;
    }

    // Lock-free 4-slot thread_local lookup cache for shared_ptr<Worker> via weak_ptr.
    // slow_find() runs under mu and returns std::pair<std::shared_ptr<Worker>, std::uint64_t> ({worker, epoch}).
    template<class Worker, class Key = int, class SlowFind, class ValidFn>
    auto cached_worker_weak(WorkerEpoch const& we, std::mutex& mu, void const* ctx, Key key,
        SlowFind&& slow_find, ValidFn&& valid) -> std::shared_ptr<Worker> {
        struct Slot {
            std::uint64_t id = 0, epoch = 0;
            void const* ctx = nullptr;
            Key key{};
            std::weak_ptr<Worker> worker;
        };
        thread_local std::array<Slot, 4> cache{};
        thread_local std::size_t next_slot = 0;
        auto const ep = we.load();
        for (auto const& s : cache) {
            if (s.id == we.id && s.epoch == ep && s.ctx == ctx && s.key == key) {
                if (auto sp = s.worker.lock(); sp && valid(*sp)) return sp;
                break;
            }
        }
        std::shared_ptr<Worker> found;
        std::uint64_t locked_ep = 0;
        {
            std::lock_guard lock(mu);
            auto res = slow_find();
            found = std::move(res.first);
            locked_ep = res.second;
        }
        if (found) cache[next_slot++ & 3u] = Slot{we.id, locked_ep, ctx, key, found};
        return found;
    }
}
