module;
#include <nexus/protocol_keyed.h>
export module plugin.snell.replay;
import std;
import plugin.snell.crypto;

export namespace snell {
    struct ReplayPolicy {
        std::uint32_t seconds = 60;
        std::uint32_t capacity = 262144;
        auto operator==(ReplayPolicy const&) const -> bool = default;
    };

    // One lifetime per cache. Sample monotonic time under the admission
    // lock so expiry order is insertion order, even across worker races.
    // A ring replaces the expiry heap. Saved hashes make growth independent
    // of key and salt processing. No entries are evicted to make room.
    class ReplayWindow {
        using Index = std::uint32_t;
        static constexpr auto end = std::numeric_limits<Index>::max();
        struct Entry {
            std::int64_t expiry;
            Salt salt;
            Index hash, next, prev;
        };
        std::unique_ptr<Entry[]> entries_;
        std::unique_ptr<Index[]> heads_;
        Index first_ = 0, count_ = 0, capacity_ = 0, mask_ = 0;
        Index const limit_;
        std::mutex mutex_;

        auto link(this ReplayWindow& self, Index i) noexcept -> void {
            auto& entry = self.entries_[i];
            auto& head = self.heads_[entry.hash & self.mask_];
            entry.prev = end;
            entry.next = std::exchange(head, i);
            if (entry.next != end) self.entries_[entry.next].prev = i;
        }

        auto expire(this ReplayWindow& self, std::int64_t now) noexcept -> void {
            while (self.count_ && self.entries_[self.first_].expiry <= now) {
                auto& entry = self.entries_[self.first_];
                if (entry.prev == end) self.heads_[entry.hash & self.mask_] = entry.next;
                else self.entries_[entry.prev].next = entry.next;
                if (entry.next != end) self.entries_[entry.next].prev = entry.prev;
                if (++self.first_ == self.capacity_) self.first_ = 0;
                --self.count_;
            }
        }

        auto grow(this ReplayWindow& self) -> void {
            auto capacity = std::min(self.limit_, self.capacity_ ? self.capacity_ * 2 : 64u);
            auto buckets = std::bit_ceil(std::min(capacity * 2, Index{1} << 31));
            auto entries = std::make_unique_for_overwrite<Entry[]>(capacity);
            if (self.count_) {
                auto suffix = self.count_ - self.first_;
                std::copy_n(self.entries_.get() + self.first_, suffix, entries.get());
                std::copy_n(self.entries_.get(), self.first_, entries.get() + suffix);
            }
            self.entries_ = std::move(entries);
            self.heads_ = std::make_unique_for_overwrite<Index[]>(buckets);
            std::fill_n(self.heads_.get(), buckets, end);
            self.mask_ = buckets - 1;
            self.first_ = 0;
            self.capacity_ = capacity;
            for (Index i = 0; i < self.count_; ++i) self.link(i);
        }
    public:
        explicit ReplayWindow(Index capacity) noexcept : limit_(capacity ? capacity : end / 2) {}

        [[nodiscard]] auto admit(this ReplayWindow& self, Services const& services, Salt const& salt, Index hash,
                                 std::int64_t lifetime) -> Result<void> {
            std::lock_guard lock(self.mutex_);
            auto now = services.monotonic_ns();
            if (now < 0 || now > std::numeric_limits<std::int64_t>::max() - lifetime)
                return std::unexpected(Error::policy);
            self.expire(now);
            if (self.count_) {
                for (auto i = self.heads_[hash & self.mask_]; i != end; i = self.entries_[i].next) {
                    auto const& e = self.entries_[i];
                    if (e.hash == hash && e.salt == salt) return std::unexpected(Error::replay);
                }
            }
            if (self.count_ == self.limit_) return std::unexpected(Error::full);
            if (self.count_ == self.capacity_) self.grow();
            auto pos = self.first_ + self.count_++;
            if (pos >= self.capacity_) pos -= self.capacity_;
            auto& entry = self.entries_[pos];
            entry.expiry = now + lifetime;
            entry.salt = salt;
            entry.hash = hash;
            self.link(pos);
            return {};
        }

        // Registry calls this only after the last listener using the window
        // was drained, so no admission can run concurrently.
        [[nodiscard]] auto empty_at(this ReplayWindow& self, std::int64_t now) -> bool {
            std::lock_guard lock(self.mutex_);
            self.expire(now);
            return self.count_ == 0;
        }
    };

    struct History {
        using Digest = std::array<Byte, 32>;
        ReplayPolicy const policy;
        Digest identity;
        Salt hash_key;
        ReplayWindow main, pings;

        History(ReplayPolicy limits, Digest const& id, Salt const& hash) noexcept
            : policy(limits), identity(id), hash_key(hash), main(limits.capacity),
              pings(limits.capacity ? std::max(16u, limits.capacity / 4) : 0) {}
        History(History const&) = delete;
        ~History() {
            // The listener registry can outlive every service table.
            for (volatile Byte& b : hash_key) b = 0;
            for (volatile Byte& b : identity) b = 0;
        }
        [[nodiscard]] auto publish(this History& self, Services const& services, Salt const& salt, bool ping)
            -> Result<void> {
            std::uint64_t hash;
            if (services.siphash24(self.hash_key.data(), key_view(salt), &hash)) return std::unexpected(Error::crypto);
            auto lifetime = static_cast<std::int64_t>(self.policy.seconds) * 1'000'000'000;
            return (ping ? self.pings : self.main).admit(services, salt, static_cast<std::uint32_t>(hash), lifetime);
        }
    };

    // The host retains this registry across listener replacements. Each
    // live configuration independently pins its PSK's two replay windows.
    class Listeners {
        std::mutex mutex_;
        std::vector<std::shared_ptr<History>> entries_;
    public:
        [[nodiscard]] auto acquire(this Listeners& self, Services const& services, View psk, ReplayPolicy policy)
            -> Result<std::shared_ptr<History>> {
            History::Digest id;
            Wipe wipe{services, id};
            if (services.blake2b_256(key_view(psk), {}, id.data())) return std::unexpected(Error::crypto);
            std::lock_guard lock(self.mutex_);
            auto const now = services.monotonic_ns();
            if (now < 0) return std::unexpected(Error::policy);
            std::erase_if(self.entries_, [now](auto const& entry) {
                return entry.use_count() == 1 && entry->main.empty_at(now) && entry->pings.empty_at(now);
            });
            for (auto const& entry : self.entries_) {
                if (!services.equal(entry->identity.data(), id.data(), id.size())) continue;
                if (entry->policy.seconds != policy.seconds) return std::unexpected(Error::window);
                if (entry->policy.capacity != policy.capacity) return std::unexpected(Error::capacity);
                return entry;
            }
            Salt key;
            Wipe wipe_key{services, key};
            if (auto r = random_bytes(services, key); !r) return std::unexpected(r.error());
            return self.entries_.emplace_back(std::make_shared<History>(policy, id, key));
        }
    };
}
