export module dns.cache;
import std;
import containers.cache_index;
import dns.message;
export import dns.cache_types;
export import dns.refresh_budget;

export namespace dns {
    // Calls are synchronized; times are monotonic milliseconds. Shared mode
    // tolerates timestamps sampled by different threads before lock acquisition.
    // The owner must assign distinct view IDs to distinct resolution policies,
    // never reuse one while its old entries or queries remain, and clear on change.
    class AddressCache {
        struct Entry {
            CacheKey key;
            AddressAnswer answer;
            std::optional<NegativeKind> negative;
            std::uint64_t expires;
            std::uint64_t revision;
        };
        struct Pending { CacheKey key; std::uint64_t query; std::optional<std::uint64_t> refresh_revision; };
        struct ExpiryNode { std::uint64_t evict_at; std::uint32_t slot; std::uint64_t revision; };
        containers::ClockTable<Entry> entries_;
        std::vector<ExpiryNode> expiry_heap_;
        detail::PendingIndex<Pending> pending_;
        std::size_t refresh_count_ = 0;
        std::size_t capacity_;
        std::size_t max_pending_;
        std::uint64_t stale_window_ms_;
        std::uint64_t generation_ = 1, now_ = 0, next_query_ = 0;
        std::atomic<std::uint64_t> visible_generation_{1};
        std::array<std::uint64_t, 2> hash_key_{detail::init_siphash_key(this)};
        bool initialized_ = false;
        mutable std::shared_mutex mutex_;
        bool shared_;
        [[nodiscard]] auto key_hash(CacheKeyView key) const noexcept -> std::size_t {
            return detail::siphash_cache_key(hash_key_, key);
        }
        [[nodiscard]] auto key_hash(CacheKey const& key) const noexcept -> std::size_t {
            return detail::siphash_cache_key(hash_key_, key);
        }
        auto ordered(std::uint64_t now) const noexcept -> std::uint64_t { return shared_ && initialized_ ? std::max(now, now_) : now; }
        auto advance(std::uint64_t now) -> std::expected<void, CacheError>;
        auto refresh_current(Pending const& pending) const -> bool;
        auto push_expiry(std::uint64_t evict_at, std::uint32_t slot, std::uint64_t revision) -> void;
        auto compact_expiry_heap() -> void;
    public:
        static constexpr std::size_t default_max_pending = 32768;
        static constexpr std::size_t max_pending_limit = std::numeric_limits<std::uint32_t>::max() / 2;
        static constexpr std::size_t max_capacity = std::numeric_limits<std::uint32_t>::max() / 2;

        // Zero disables insertion; entries and pending queries are softly bounded.
        explicit AddressCache(std::size_t capacity, std::uint64_t stale_window_ms = 0, bool shared = false,
                              std::size_t max_pending = default_max_pending)
            : entries_(std::min<std::size_t>(capacity, max_capacity)),
              capacity_(std::min<std::size_t>(capacity, max_capacity)),
              max_pending_(std::min<std::size_t>(max_pending, max_pending_limit)),
              stale_window_ms_(stale_window_ms), shared_(shared) {}
        [[nodiscard]] auto capacity() const noexcept -> std::size_t { return capacity_; }
        [[nodiscard]] auto max_pending() const noexcept -> std::size_t { return max_pending_; }
        [[nodiscard]] auto generation() const noexcept -> std::uint64_t { return visible_generation_.load(std::memory_order_acquire); }
        // Register before each external query; bounded by max_pending().
        // Tokens belong to this instance and must be canceled on failure.
        [[nodiscard]] auto begin_query(CacheKey key) -> std::expected<CacheToken, CacheError>;
        // Reserve a publication token for an eligible stale entry. Empty means
        // ineligible, a same-key token exists, or the registered-token limit is
        // full. Superseding a token does not stop its work: the asynchronous
        // owner must independently bound and drain actual in-flight tasks.
        [[nodiscard]] auto begin_refresh(CacheKey key, std::uint64_t now, std::size_t max_registered_refreshes)
            -> std::expected<std::optional<CacheToken>, CacheError>;
        [[nodiscard]] auto cancel_query(CacheToken token) -> std::expected<void, CacheError>;
        [[nodiscard]] auto size() const -> std::size_t {
            std::shared_lock lock(mutex_);
            return entries_.size();
        }
        [[nodiscard]] auto lookup_state(CacheKeyView key, std::uint64_t now, bool want_stale = false)
            -> std::expected<AddressLookupResult, CacheError>;
        [[nodiscard]] auto lookup(CacheKey key, std::uint64_t now)
            -> std::expected<std::optional<AddressAnswer>, CacheError>;
        // Positive entries only. A stale hit has TTL 1 and is unavailable when
        // less than one second remains in the configured window. It does not
        // extend the original deadlines; the caller owns refresh scheduling.
        [[nodiscard]] auto lookup_stale(CacheKey key, std::uint64_t now)
            -> std::expected<std::optional<StaleAddressAnswer>, CacheError>;
        [[nodiscard]] auto lookup_negative(CacheKey key, std::uint64_t now)
            -> std::expected<std::optional<NegativeKind>, CacheError>;
        [[nodiscard]] auto publish_negative(CacheKey key, NegativeKind kind, std::uint32_t ttl,
                                             std::uint64_t now, CacheToken token) -> std::expected<void, CacheError>;
        // Token must be captured before the external query starts and used once,
        // only with this instance and the registered key. A successful publication
        // invalidates earlier pending queries for the same key. Caller supplies
        // the remaining positive TTL and a verified, policy-approved answer.
        [[nodiscard]] auto publish(CacheKey key, AddressAnswer answer, std::uint64_t now, CacheToken token)
            -> std::expected<void, CacheError>;
        // A definitive negative answer removes the same-key positive value and
        // prevents older in-flight queries from restoring it; no negative is cached.
        [[nodiscard]] auto invalidate(CacheKey key, std::uint64_t now, CacheToken token)
            -> std::expected<void, CacheError>;
        [[nodiscard]] auto clear(std::uint64_t now) -> std::expected<void, CacheError>;
    };
}
