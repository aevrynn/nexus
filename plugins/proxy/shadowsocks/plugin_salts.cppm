export module plugin.shadowsocks.salts;
import std;
import plugin.shadowsocks.clock;
import plugin.shadowsocks.wire;

export namespace ss2022 {
    template<std::size_t capacity = 65536>
    class SaltTable {
        static constexpr std::size_t shard_count = 32;

        struct Entry {
            Tick admitted;
            std::uint32_t hash;
            Byte length;
            std::array<Byte, 32> salt;
        };
        // The FIFO and open-addressed index grow together. Store slot + 1
        // in the index so zero remains an unoccupied bucket.
        struct alignas(64) Shard {
            std::mutex mutex;
            std::unique_ptr<Entry[]> ring;
            std::vector<std::uint32_t> buckets;
            std::size_t head = 0, count = 0, reserved = 0;
            std::atomic<Tick> last{std::numeric_limits<Tick>::min()};

            [[nodiscard]] auto size(this Shard const& self) noexcept -> std::size_t {
                return self.buckets.size() / 2;
            }

            auto grow(this Shard& self) -> void {
                auto next_size = std::max<std::size_t>(8, self.size() * 2);
                auto ring = std::make_unique_for_overwrite<Entry[]>(next_size);
                std::vector<std::uint32_t> next(next_size * 2);
                auto mask = next.size() - 1;
                for (std::size_t i = 0; i < self.count; ++i) {
                    ring[i] = self.ring[(self.head + i) & (self.size() - 1)];
                    auto pos = ring[i].hash & mask;
                    while (next[pos]) pos = (pos + 1) & mask;
                    next[pos] = static_cast<std::uint32_t>(i + 1);
                }
                self.ring = std::move(ring);
                self.buckets = std::move(next);
                self.head = 0;
            }

            auto erase_oldest(this Shard& self) noexcept -> void {
                auto mask = self.buckets.size() - 1;
                auto hole = self.ring[self.head].hash & mask;
                while (self.buckets[hole] != self.head + 1) hole = (hole + 1) & mask;
                for (auto i = (hole + 1) & mask; self.buckets[i]; i = (i + 1) & mask) {
                    auto ideal = self.ring[self.buckets[i] - 1].hash & mask;
                    if (((hole - ideal) & mask) < ((i - ideal) & mask)) {
                        self.buckets[hole] = self.buckets[i];
                        hole = i;
                    }
                }
                self.buckets[hole] = 0;
                --self.count;
                self.head = (self.head + 1) & (self.size() - 1);
            }

            [[nodiscard]] auto expire(this Shard& self, Tick& now) noexcept -> std::size_t {
                auto latest = self.last.load(std::memory_order_relaxed);
                if (latest > now) now = latest;
                else if (latest < now) self.last.store(now, std::memory_order_release);
                auto old = self.count;
                while (self.count && elapsed(now, self.ring[self.head].admitted) >= idle_ns)
                    self.erase_oldest();
                return old - self.count;
            }

            [[nodiscard]] auto contains(this Shard const& self, Bytes salt, std::uint32_t hash) noexcept -> bool {
                if (!self.count) return false;
                auto mask = self.buckets.size() - 1;
                for (auto pos = hash & mask; self.buckets[pos]; pos = (pos + 1) & mask) {
                    auto const& item = self.ring[self.buckets[pos] - 1];
                    if (item.hash == hash && item.length == salt.size() &&
                        !std::memcmp(item.salt.data(), salt.data(), salt.size())) return true;
                }
                return false;
            }

            auto insert(this Shard& self, Bytes salt, std::uint32_t hash, Tick now) -> void {
                if (self.count == self.size()) self.grow();
                auto mask = self.buckets.size() - 1;
                auto pos = hash & mask;
                while (self.buckets[pos]) pos = (pos + 1) & mask;
                auto index = (self.head + self.count) & (self.size() - 1);
                auto& entry = self.ring[index];
                entry.admitted = now;
                entry.hash = hash;
                entry.length = static_cast<Byte>(salt.size());
                std::memcpy(entry.salt.data(), salt.data(), salt.size());
                self.buckets[pos] = static_cast<std::uint32_t>(index + 1);
                ++self.count;
            }
        };

        SaltClock clock_;
        alignas(64) std::atomic<std::size_t> total_{};
        std::atomic<std::uint32_t> draining_{};
        std::array<Shard, shard_count> shards_;

        [[nodiscard]] static auto hash_salt(Bytes salt) noexcept -> std::uint32_t {
            Id hash = 0x9e3779b97f4a7c15ULL ^ salt.size();
            for (std::size_t i = 0; i < salt.size(); i += 16) {
                Id first, second;
                std::memcpy(&first, salt.data() + i, 8);
                std::memcpy(&second, salt.data() + i + 8, 8);
                hash = (hash ^ first) * 0xbf58476d1ce4e5b9ULL;
                hash = (hash ^ second) * 0x94d049bb133111ebULL;
            }
            return static_cast<std::uint32_t>(hash ^ (hash >> 32));
        }

        [[nodiscard]] auto reserve(this SaltTable& self, bool batch) noexcept -> std::size_t {
            auto current = self.total_.load(std::memory_order_acquire);
            while (current < capacity) {
                auto available = capacity - current;
                auto count = batch ? std::clamp<std::size_t>(available / shard_count, 1, 16) : 1;
                if (self.total_.compare_exchange_weak(current, current + count, std::memory_order_acq_rel))
                    return count;
            }
            return 0;
        }

        [[nodiscard]] auto insert(this SaltTable& self, Shard& shard, Bytes salt, std::uint32_t hash,
                                  Tick now, bool first) -> Result<void> {
            std::lock_guard lock(shard.mutex);
            bool batch = !self.draining_.load(std::memory_order_acquire);
            auto expired = shard.expire(now);
            if (expired) {
                auto keep = batch ? std::min(expired, 32 - shard.reserved) : 0;
                shard.reserved += keep;
                if (expired > keep) self.total_.fetch_sub(expired - keep, std::memory_order_acq_rel);
            }
            if (shard.contains(salt, hash)) return std::unexpected(Error::duplicate);
            if (!shard.reserved) shard.reserved = self.reserve(batch && first);
            if (!shard.reserved) return std::unexpected(Error::full);
            shard.insert(salt, hash, now);
            --shard.reserved;
            return {};
        }

        // A full shard can reclaim expired slots and reservations from
        // others. Never hold more than one lock while sweeping.
        [[nodiscard]] auto sweep(this SaltTable& self, Tick now) -> Tick {
            now = std::max(now, self.clock_.latest());
            for (auto const& shard : self.shards_)
                now = std::max(now, shard.last.load(std::memory_order_acquire));
            for (auto& shard : self.shards_) {
                std::lock_guard lock(shard.mutex);
                auto local = now;
                auto freed = shard.expire(local) + std::exchange(shard.reserved, 0);
                if (freed) self.total_.fetch_sub(freed, std::memory_order_acq_rel);
            }
            return now;
        }

    public:
        [[nodiscard]] auto size(this SaltTable& self) -> std::size_t {
            auto now = self.clock_.latest();
            std::size_t live = 0;
            for (auto& shard : self.shards_) {
                std::lock_guard lock(shard.mutex);
                auto local = now;
                if (auto expired = shard.expire(local)) self.total_.fetch_sub(expired, std::memory_order_acq_rel);
                live += shard.count;
            }
            return live;
        }

        [[nodiscard]] auto admit(this SaltTable& self, Bytes salt, Stamp now, Id timestamp, auto&& sample)
            -> Result<void> {
            if (!valid_key_size(salt.size())) return std::unexpected(Error::length);
            auto tick = self.clock_.admit(now, timestamp, sample);
            if (!tick) return std::unexpected(tick.error());
            auto hash = hash_salt(salt);
            auto& shard = self.shards_[salt.front() % shard_count];
            auto status = self.insert(shard, salt, hash, *tick, true);
            if (status || status.error() != Error::full) return status;
            self.draining_.fetch_add(1, std::memory_order_acq_rel);
            struct Drain {
                std::atomic<std::uint32_t>& count;
                ~Drain() { count.fetch_sub(1, std::memory_order_release); }
            } drain{self.draining_};
            for (unsigned pass = 0; pass < 2; ++pass) {
                *tick = self.sweep(*tick);
                status = self.insert(shard, salt, hash, *tick, false);
                if (status || status.error() != Error::full) break;
            }
            return status;
        }
    };
}
