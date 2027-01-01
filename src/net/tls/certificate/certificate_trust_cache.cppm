export module tls.certificate_trust_cache;
import containers.flat_hash_map;
import crypto;
import std;
import tls.certificate_trust;

export namespace tls::detail {
    struct StatKey {
        std::uint64_t dev = 0, ino = 0, size = 0;
        std::int64_t mtime_sec = 0, mtime_nsec = 0, ctime_sec = 0, ctime_nsec = 0;
        auto operator<=>(StatKey const&) const = default;
        auto operator==(StatKey const&) const -> bool = default;
    };

    struct StatKeyHash {
        auto operator()(StatKey const& k) const noexcept -> std::size_t {
            std::size_t h = std::hash<std::uint64_t>{}(k.dev);
            auto mix = [&](std::uint64_t v) noexcept {
                h ^= std::hash<std::uint64_t>{}(v) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            };
            mix(k.ino);
            mix(k.size);
            mix(static_cast<std::uint64_t>(k.mtime_sec));
            mix(static_cast<std::uint64_t>(k.mtime_nsec));
            mix(static_cast<std::uint64_t>(k.ctime_sec));
            mix(static_cast<std::uint64_t>(k.ctime_nsec));
            return h;
        }
    };

    struct DigestHash {
        auto operator()(std::array<std::uint8_t, 32> const& d) const noexcept -> std::size_t {
            std::size_t v = 0;
            std::memcpy(&v, d.data(), sizeof(v));
            return v;
        }
    };

    struct StatEntry {
        std::weak_ptr<TrustAnchors const> anchors;
        std::array<std::uint8_t, 32> sha256{};
        bool had_duplicates = false;
    };

    struct ContentEntry {
        std::weak_ptr<TrustAnchors const> anchors;
        bool had_duplicates = false;
    };

    struct TrustBundleCache {
        static constexpr std::size_t kPinnedSlots = 4;
        std::mutex mutex;
        containers::FlatHashMap<StatKey, StatEntry, StatKeyHash> by_stat;
        containers::FlatHashMap<std::array<std::uint8_t, 32>, ContentEntry, DigestHash> by_content;
        std::array<SharedTrustAnchors, kPinnedSlots> recent_pins{};
        SharedTrustAnchors os_system_pin;

        auto pin_recent(SharedTrustAnchors const& value) noexcept -> void {
            if (!value) return;
            std::size_t pos = kPinnedSlots - 1;
            for (std::size_t i = 0; i < kPinnedSlots; ++i)
                if (recent_pins[i].get() == value.get()) { pos = i; break; }
            for (std::size_t i = pos; i > 0; --i) recent_pins[i] = std::move(recent_pins[i - 1]);
            recent_pins[0] = value;
        }

        auto prune_if_needed() -> void {
            if (by_stat.size() > 64) containers::erase_if(by_stat, [](auto const& kv) { return kv.second.anchors.expired(); });
            if (by_content.size() > 64) containers::erase_if(by_content, [](auto const& kv) { return kv.second.anchors.expired(); });
        }
    };

    inline auto trust_bundle_cache() -> TrustBundleCache& {
        static TrustBundleCache cache;
        return cache;
    }

    inline auto is_small_and_recent_sec(StatKey const& key, bool ignore_size = false) noexcept -> bool {
        if (!ignore_size && key.size > 16384) return false;
        auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        auto diff = [](std::int64_t a, std::int64_t b) noexcept -> std::int64_t {
            return a >= b ? (a - b) : (b - a);
        };
        return diff(now_sec, key.mtime_sec) <= 2 || diff(now_sec, key.ctime_sec) <= 2;
    }

    template<class ReadFn>
    auto load_cached_trust_file(TrustBundleCache& cache, StatKey const& skey, bool is_recent,
                                bool skip_duplicates, ReadFn&& read_bytes)
        -> std::expected<SharedTrustAnchors, TrustBundleError> {
        SharedTrustAnchors stat_hit;
        std::array<std::uint8_t, 32> stat_sha256{};
        bool stat_matched = false;
        {
            std::lock_guard lock(cache.mutex);
            if (auto it = cache.by_stat.find(skey); it != cache.by_stat.end()) {
                if (auto locked = it->second.anchors.lock(); locked && (!it->second.had_duplicates || skip_duplicates)) {
                    stat_hit = std::move(locked);
                    stat_sha256 = it->second.sha256;
                    stat_matched = true;
                    cache.pin_recent(stat_hit);
                }
            }
        }
        if (stat_matched && !is_recent) return stat_hit;
        auto bytes = read_bytes();
        if (!bytes) return std::unexpected(bytes.error());
        auto digest = crypto::digest(crypto::Hash::sha256,
            std::span(reinterpret_cast<std::uint8_t const*>(bytes->data()), bytes->size()));
        if (!digest || digest->size() != 32) return std::unexpected(TrustBundleError::io_error);
        std::array<std::uint8_t, 32> sha256{};
        std::ranges::copy(*digest, sha256.begin());
        if (stat_matched && sha256 == stat_sha256) return stat_hit;
        auto lookup_content = [&]() -> SharedTrustAnchors {
            if (auto it = cache.by_content.find(sha256); it != cache.by_content.end()) {
                if (auto locked = it->second.anchors.lock(); locked && (!it->second.had_duplicates || skip_duplicates)) {
                    cache.by_stat[skey] = StatEntry{locked, sha256, it->second.had_duplicates};
                    cache.pin_recent(locked);
                    cache.prune_if_needed();
                    return locked;
                }
            }
            return {};
        };
        {
            std::lock_guard lock(cache.mutex);
            if (auto hit = lookup_content()) return hit;
        }
        auto parsed = parse_trust_bundle_raw(*bytes, skip_duplicates);
        if (!parsed) return std::unexpected(parsed.error());
        auto created = make_shared_trust_anchors(std::move(parsed->certificates));
        bool const had_dups = parsed->had_duplicates;
        std::lock_guard lock(cache.mutex);
        if (auto hit = lookup_content()) return hit;
        cache.by_content[sha256] = ContentEntry{created, had_dups};
        cache.by_stat[skey] = StatEntry{created, sha256, had_dups};
        cache.pin_recent(created);
        cache.prune_if_needed();
        return created;
    }
}
