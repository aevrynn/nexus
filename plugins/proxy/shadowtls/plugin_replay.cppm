module;
#include <nexus/protocol_keyed.h>
export module plugin.shadowtls.replay;
import std;
import plugin.shadowtls.records;

export namespace shadowtls {
    class ReplayWindow {
        static constexpr std::size_t shard_count = 32;
        using Key = std::array<Byte, 64>;
        struct Entry {
            Key key;
            std::uint16_t bucket, next;
        };
        struct Shard {
            std::array<std::uint16_t, 512> heads{};
            std::vector<Entry> entries;
            std::uint16_t slot = 0;

            Shard() { entries.reserve(8); }

            // Links use one-based indices. Growth never invalidates them.
            [[nodiscard]] auto record(this Shard& self, Key const& key, std::uint16_t bucket) -> bool {
                auto& head = self.heads[bucket];
                for (auto link = head; link; link = self.entries[link - 1].next)
                    if (self.entries[link - 1].key == key) return false;
                if (self.entries.size() == 256) {
                    auto& oldest = self.entries[self.slot];
                    auto* link = &self.heads[oldest.bucket];
                    while (*link != self.slot + 1) link = &self.entries[*link - 1].next;
                    *link = oldest.next;
                    oldest = {key, bucket, head};
                } else {
                    self.entries.push_back({key, bucket, head});
                }
                head = self.slot + 1;
                self.slot = (self.slot + 1) & 255;
                return true;
            }
        };
        struct History {
            std::array<std::unique_ptr<Shard>, shard_count> shards;
            std::size_t references = 0;
        };
        struct alignas(64) ShardLock { std::mutex mutex; };
    public:
        struct Registry {
            std::mutex lock;
            std::array<ShardLock, shard_count> locks;
            Random salt{};
            std::map<Random, History> histories;
        };

    private:
        // The shared listener resource owns every history across the
        // overlap between a candidate and the draining configuration.
        Registry* registry_;
        Services const* api_;
        std::map<Random, History>::iterator identity_;
        ReplayWindow(Registry& owner, Services const& api, std::map<Random, History>::iterator identity)
            : registry_(&owner), api_(&api), identity_(identity) {
            ++identity_->second.references;
        }
    public:
        ReplayWindow(ReplayWindow const&) = delete;
        auto operator=(ReplayWindow const&) -> ReplayWindow& = delete;
        ReplayWindow(ReplayWindow&& other) noexcept
            : registry_(other.registry_), api_(std::exchange(other.api_, nullptr)), identity_(other.identity_) {}
        ~ReplayWindow() {
            if (!api_) return;
            auto& owner = *registry_;
            std::lock_guard lock(owner.lock);
            if (--identity_->second.references == 0) owner.histories.erase(identity_);
            if (owner.histories.empty()) api_->host->crypto->cleanse(owner.salt.data(), owner.salt.size());
        }

        [[nodiscard]] static auto acquire(Registry& owner, Services const& api, Input secret)
            -> std::expected<ReplayWindow, Error> {
            std::lock_guard guard(owner.lock);
            if (owner.histories.empty() && api.host->secure_random(owner.salt.data(), owner.salt.size()))
                return std::unexpected(Error::backend);
            Random tag;
            if (api.hmac(NX_SHA256, view(owner.salt), view(secret), {}, tag.data(), tag.size()))
                return std::unexpected(Error::backend);
            return ReplayWindow(owner, api, owner.histories.try_emplace(tag).first);
        }

        [[nodiscard]] auto admit(this ReplayWindow const& self, Input hello) -> bool {
            Key key;
            std::copy_n(hello.data() + 6, 32, key.data());
            std::copy_n(hello.data() + 39, 32, key.data() + 32);
            std::uint64_t hash = 14695981039346656037ull;
            for (auto b : key) hash = (hash ^ b) * 1099511628211ull;
            auto index = hash % shard_count;
            auto bucket = static_cast<std::uint16_t>((hash / shard_count) & 511);
            std::lock_guard guard(self.registry_->locks[index].mutex);
            auto& shard = self.identity_->second.shards[index];
            if (!shard) shard = std::make_unique<Shard>();
            return shard->record(key, bucket);
        }
    };
}
