export module net.connection_pool;
import std;

export namespace net {
    using PoolClock=std::chrono::steady_clock;
    enum class PoolError { closed,full,exhausted,invalid };
    struct PoolOptions {
        std::size_t max_sessions=0,min_idle=0; // 0 = unbounded (aligned with sing-box)
        std::chrono::milliseconds idle_timeout{30000},check_interval{30000};
        std::optional<std::size_t> max_leases{};
        std::chrono::milliseconds rotation_interval{0};
        bool limit_draining = false;
        auto valid() const noexcept -> bool {
            return rotation_interval.count()>=0 && (max_sessions==0 || min_idle<=max_sessions) &&
                idle_timeout>=std::chrono::milliseconds(1) && idle_timeout<=std::chrono::hours(24) &&
                check_interval>=std::chrono::milliseconds(1) && check_interval<=std::chrono::hours(24);
        }
    };
    // A worker owns this pool and all its connections. Leases only borrow;
    // they cannot outlive the pool. Connection supplies usable(), cancel()
    // and drained(). A retired connection is destroyed only after its I/O
    // root has drained. The host stops and drains before destroying the pool.
    struct EmptyLeaseCount {};
    template<class Connection,bool Shared=false>
    class ConnectionPool {
        struct Entry {
            std::unique_ptr<Connection> connection;
            std::uint64_t sequence;
            PoolClock::time_point idle_since,created;
            std::conditional_t<Shared,std::size_t,bool> leased=0;
            bool retiring=false,draining=false;
            std::size_t index=0;
        };
        PoolOptions options_;
        std::vector<std::unique_ptr<Entry>> entries_;
        std::size_t creating_=0;
        std::uint64_t next_sequence_=1, generation_=1;
        bool closed_=false;
        [[no_unique_address]] std::conditional_t<Shared,std::size_t,EmptyLeaseCount> leases_{};
        auto lease_limit() const noexcept -> std::size_t {
            return options_.max_leases.value_or(options_.max_sessions);
        }
        // cancel(), stop() and released() may synchronously release a sibling.
        // Never erase a node under a callback or an active traversal.
        unsigned depth_ = 0;
        struct Guard {
            unsigned& depth;
            explicit Guard(unsigned& d) : depth(d) { ++depth; }
            ~Guard() { --depth; }
        };
        auto remove(std::size_t i) noexcept -> void {
            auto old = std::move(entries_[i]);
            if (i + 1 != entries_.size()) {
                entries_[i] = std::move(entries_.back());
                entries_[i]->index = i;
            }
            entries_.pop_back();
        }
        auto collect() noexcept -> void {
            if (depth_) return;
            Guard guard(depth_);
            for (std::size_t i = 0; i < entries_.size();) {
                auto const& e = *entries_[i];
                if (!e.leased && e.retiring && e.connection->drained()) remove(i);
                else ++i;
            }
        }
        auto retire(Entry& entry) noexcept -> void {
            if (entry.retiring) return;
            entry.retiring=true; entry.connection->cancel();
        }
        // Rotation is checked on demand. An in-flight stream keeps its lease until release.
        auto rotate(Entry& entry,PoolClock::time_point now) noexcept -> void {
            if (entry.retiring) return;
            if (!entry.draining) {
                if constexpr (requires(Connection const& connection) { { connection.reusable(now) } noexcept; })
                    entry.draining = !entry.connection->reusable(now);
                if (options_.rotation_interval.count() && now>=entry.created &&
                    now-entry.created>=options_.rotation_interval) entry.draining=true;
            }
            if (entry.draining && !entry.leased) retire(entry);
        }
        auto release(Entry& entry,PoolClock::time_point now) noexcept -> void {
            Guard guard(depth_);
            if constexpr(Shared){--entry.leased;--leases_;if(!entry.leased)entry.idle_since=now;}
            else{entry.leased=false;entry.idle_since=now;}
            if (closed_ || !entry.connection->usable()) retire(entry);
            else rotate(entry,now);
            if constexpr (requires(Connection& value) { { value.released() } noexcept; }) entry.connection->released();
            if (depth_ == 1 && !entry.leased && entry.retiring && entry.connection->drained())
                remove(entry.index);
        }
    public:
        class Lease {
            friend class ConnectionPool;
            ConnectionPool* pool_=nullptr;
            Entry* entry_=nullptr;
            Lease(ConnectionPool& pool,Entry& entry) noexcept : pool_(&pool),entry_(&entry) {
                if constexpr(Shared){++entry.leased;++pool.leases_;}else entry.leased=true;
                if constexpr (requires(Connection& value) { { value.acquired() } noexcept; }) entry.connection->acquired();
            }
        public:
            Lease(Lease const&)=delete;
            auto operator=(Lease const&) -> Lease& = delete;
            Lease(Lease&& other) noexcept : pool_(std::exchange(other.pool_,nullptr)),entry_(other.entry_) {}
            auto operator=(Lease&& other) noexcept -> Lease& {
                if (this!=&other) { reset(); pool_=std::exchange(other.pool_,nullptr); entry_=other.entry_; } return *this;
            }
            ~Lease() { reset(); }
            auto connection() const noexcept -> Connection& { return *entry_->connection; }
            auto sequence() const noexcept -> std::uint64_t { return entry_->sequence; }
            auto reset(PoolClock::time_point now=PoolClock::now()) noexcept -> void {
                if (auto* owner = std::exchange(pool_, nullptr)) owner->release(*entry_, now);
            }
        };
        class Creation {
            friend class ConnectionPool;
            ConnectionPool* pool_=nullptr;
            std::uint64_t generation_;
            explicit Creation(ConnectionPool& pool) noexcept : pool_(&pool), generation_(pool.generation_) { ++pool.creating_; }
        public:
            Creation(Creation const&)=delete;
            auto operator=(Creation const&) -> Creation& = delete;
            Creation(Creation&& other) noexcept : pool_(std::exchange(other.pool_,nullptr)), generation_(other.generation_) {}
            auto operator=(Creation&& other) noexcept -> Creation& {
                if (this!=&other) { reset(); pool_=std::exchange(other.pool_,nullptr); generation_=other.generation_; } return *this;
            }
            ~Creation() { reset(); }
            auto reset() noexcept -> void { if (pool_) { --pool_->creating_; pool_=nullptr; } }
            // A published connection must be usable. A connection that
            // pools concurrently during startup must gate its I/O until
            // setup completes and invalidate itself if setup fails.
            auto commit(std::unique_ptr<Connection>&& connection,PoolClock::time_point now=PoolClock::now())
                -> std::expected<Lease,PoolError> {
                if (!pool_ || !connection || !connection->usable()) return std::unexpected(PoolError::invalid);
                auto& pool=*pool_;
                if (pool.closed_ || generation_ != pool.generation_) return std::unexpected(PoolError::closed);
                if (!pool.next_sequence_) return std::unexpected(PoolError::exhausted);
                auto entry=std::make_unique<Entry>(nullptr,pool.next_sequence_,now,now);
                auto* accepted=entry.get();
                accepted->index=pool.entries_.size();
                pool.entries_.push_back(std::move(entry));
                accepted->connection=std::move(connection);
                ++pool.next_sequence_; reset();
                return Lease(pool,*accepted);
            }
        };
        explicit ConnectionPool(PoolOptions options) : options_(options) {
            if (!options.valid()) throw std::invalid_argument("invalid connection pool limits");
            entries_.reserve(options.max_sessions ? std::min<std::size_t>(options.max_sessions,64) : 16);
        }
        ConnectionPool(ConnectionPool const&)=delete;
        auto operator=(ConnectionPool const&) -> ConnectionPool& = delete;
        auto acquire(std::uint64_t exclude_seq = 0,PoolClock::time_point now=PoolClock::now(),
                     std::size_t spread = 0) noexcept -> std::optional<Lease> {
            return acquire_if([](Connection const&) noexcept { return true; }, exclude_seq, now, spread);
        }
        template<class Match>
        auto acquire_if(Match match, std::uint64_t exclude_seq = 0, PoolClock::time_point now = PoolClock::now(),
                        std::size_t spread = 0) noexcept -> std::optional<Lease> {
            if (closed_) return {};
            if constexpr(Shared)if(auto cap=lease_limit();cap && leases_+creating_>=cap)return {};
            Guard guard(depth_);
            Entry* selected=nullptr;
            for (auto& owned:entries_) {
                auto& entry=*owned;
                if (!entry.connection->usable()) { retire(entry); continue; }
                rotate(entry,now);
                if (entry.draining) continue;
                if (exclude_seq && entry.sequence == exclude_seq) continue;
                bool available;
                if constexpr(Shared)available=entry.connection->available();else available=!entry.leased;
                if (!available || entry.retiring || !match(*entry.connection)) continue;
                if constexpr (Shared) {
                    if (spread) {
                        if (entry.leased >= spread) continue;
                        if (!selected || entry.leased < selected->leased) selected = &entry;
                        continue;
                    }
                }
                if (!selected || selected->sequence < entry.sequence) selected = &entry;
            }
            if (!selected) return {};
            return Lease(*this,*selected);
        }
        auto active_count() const noexcept -> std::size_t {
            return static_cast<std::size_t>(std::ranges::count_if(entries_,[](auto const& entry) {
                return !entry->retiring && !entry->draining;
            }));
        }
        auto reserve(PoolClock::time_point now=PoolClock::now()) noexcept -> std::expected<Creation,PoolError> {
            if (closed_) return std::unexpected(PoolError::closed);
            if (!next_sequence_) return std::unexpected(PoolError::exhausted);
            if constexpr(Shared)if(auto cap=lease_limit();cap && leases_+creating_>=cap)return std::unexpected(PoolError::full);
            Guard guard(depth_);
            if (options_.rotation_interval.count() || requires(Connection const& connection) { connection.reusable(now); })
                for (auto& entry:entries_) rotate(*entry,now);
            auto const count = options_.limit_draining ? entries_.size() : active_count();
            if (options_.max_sessions && count+creating_>=options_.max_sessions) return std::unexpected(PoolError::full);
            return Creation(*this);
        }
        auto idle_count() const noexcept -> std::size_t {
            return std::ranges::count_if(entries_,[](auto const& entry) {
                return !entry->leased && !entry->retiring && !entry->draining && entry->connection->usable();
            });
        }
        auto prewarm_needed() const noexcept -> std::size_t {
            if (closed_) return 0;
            auto available=idle_count()+creating_;
            auto deficit=available<options_.min_idle ? options_.min_idle-available : 0;
            auto active=active_count();
            auto sess_headroom=options_.max_sessions
                ? options_.max_sessions-std::min(options_.max_sessions,active+creating_)
                : deficit;
            if constexpr(Shared) {
                auto cap=lease_limit();
                auto lease_headroom=cap ? cap-std::min(cap,leases_+creating_) : deficit;
                return std::min({deficit,sess_headroom,lease_headroom});
            }
            return std::min(deficit,sess_headroom);
        }
        // Invalidate in-progress dials and stop assigning new logical streams
        // to the old path. Existing leases keep the carrier until last release.
        auto reset_network() noexcept -> void {
            ++generation_;
            for (auto& entry : entries_) entry->draining = true;
            trim_idle();
        }
        // Memory pressure must not advance live carriers' rotation clocks.
        auto trim_idle() noexcept -> void {
            trim_idle_if([](Connection const&) noexcept { return true; });
        }
        template<class Match>
        auto trim_idle_if(Match match) noexcept -> void {
            {
                Guard guard(depth_);
                for (auto& entry : entries_)
                    if (!entry->leased && match(*entry->connection)) retire(*entry);
            }
            collect();
        }
        auto reap(PoolClock::time_point now,bool maintain_min_idle=true) noexcept -> void {
            {
                Guard guard(depth_);
                if (options_.rotation_interval.count() || requires(Connection const& connection) { connection.reusable(now); })
                    for (auto& entry:entries_) rotate(*entry,now);
                auto idle=idle_count();
                auto minimum=maintain_min_idle ? options_.min_idle : 0;
                for (auto& owned:entries_) {
                    auto& entry=*owned;
                    if (!entry.connection->usable()) retire(entry);
                    if (!entry.leased && !entry.retiring && idle>minimum && now>=entry.idle_since && now-entry.idle_since>=options_.idle_timeout) {
                        retire(entry); --idle;
                    }
                }
            }
            collect();
        }
        template<class Fn>
        auto retire_or_keep(Fn&& keep_active) noexcept -> void {
            {
                Guard guard(depth_);
                for (auto& entry:entries_) {
                    if (!entry->retiring && entry->leased && keep_active(*entry->connection)) continue;
                    if constexpr (requires(Connection& connection) {{connection.stop()} noexcept;}) entry->connection->stop();
                    retire(*entry);
                }
            }
            collect();
        }
        auto retire_all() noexcept -> void {
            {
                Guard guard(depth_);
                for (auto& entry:entries_) {
                    if constexpr (requires(Connection& connection) {{connection.stop()} noexcept;}) entry->connection->stop();
                    retire(*entry);
                }
            }
            collect();
        }
        auto stop() noexcept -> void {
            Guard guard(depth_);
            closed_=true;
            for (auto& entry:entries_) {
                if constexpr (requires(Connection& connection) {{connection.stop()} noexcept;}) entry->connection->stop();
                retire(*entry);
            }
        }
        auto drained() const noexcept -> bool {
            return !creating_ && std::ranges::all_of(entries_,[](auto const& entry) { return !entry->leased && entry->connection->drained(); });
        }
        auto size() const noexcept -> std::size_t { return entries_.size(); }
        auto options() const noexcept -> PoolOptions const& { return options_; }
    };
}
