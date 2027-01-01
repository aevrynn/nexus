module;
#include <nexus/protocol_listener.h>
export module plugin.shadowsocks.directory;
import std;
import plugin.shadowsocks.wire;
import plugin.shadowsocks.crypto;
import plugin.shadowsocks.clock;
import plugin.shadowsocks.replay;
import plugin.shadowsocks.salts;

export namespace ss2022 {
    // The full digest identifies replay history across configurations.
    // Only the first 16 bytes are used for the SIP023 identity header.
    using Digest = std::array<Byte, 32>;

    class History {
        std::once_flag once_;
        std::unique_ptr<SaltTable<>> salts_;

    public:
        [[nodiscard]] auto admit(this History& self, Crypto crypto, Bytes salt, Stamp now, Id timestamp)
            -> Result<void> {
            // Provisioning an idle user does not allocate 32 replay shards.
            std::call_once(self.once_, [&] { self.salts_ = std::make_unique<SaltTable<>>(); });
            return self.salts_->admit(salt, now, timestamp, [&] { return crypto.sample(); });
        }
    };

    struct User {
        Digest digest;
        Id token;
        std::string name;
        std::optional<Secret> key;
        std::shared_ptr<History> history;
    };

    // No raw key, service pointer or host handle survives in this registry.
    // Static history is permanent. A dynamic entry is collectible 90 seconds
    // after its last directory snapshot releases it. Only configuration
    // changes take the lock, once for the complete batch of users.
    class Histories {
        struct Entry {
            std::shared_ptr<History> history;
            bool permanent = false;
            mutable std::optional<Tick> unused;
        };
        std::mutex mutex_;
        std::map<Digest, Entry> entries_;

        [[nodiscard]] auto acquire(this Histories& self, Digest const& digest, bool permanent)
            -> std::shared_ptr<History> {
            auto it = self.entries_.find(digest);
            if (it == self.entries_.end())
                it = self.entries_.emplace(digest, Entry{std::make_shared<History>()}).first;
            auto& entry = it->second;
            entry.permanent |= permanent;
            entry.unused.reset();
            return entry.history;
        }
    public:
        [[nodiscard]] static auto shared() -> Histories& {
            static Histories pool;
            return pool;
        }
        [[nodiscard]] auto primary(this Histories& self, Digest const& digest) -> std::shared_ptr<History> {
            std::lock_guard lock(self.mutex_);
            return self.acquire(digest, true);
        }
        auto publish(this Histories& self, std::span<User> users, Tick now, bool permanent) -> void {
            std::lock_guard lock(self.mutex_);
            if (!permanent) {
                std::erase_if(self.entries_, [&](auto const& item) {
                    auto const& entry = item.second;
                    if (entry.permanent) return false;
                    if (entry.history.use_count() > 1) {
                        entry.unused.reset();
                        return false;
                    }
                    if (!entry.unused || now < *entry.unused) entry.unused = now;
                    return elapsed(now, *entry.unused) >= 90 * second_ns;
                });
            }
            for (auto& user : users) user.history = self.acquire(user.digest, permanent);
        }
    };

    class Directory {
        Id seed_ = 0;
        std::vector<User> users_;
        std::vector<Slot> buckets_;

        [[nodiscard]] auto position(this Directory const& self, Crypto crypto, Bytes hash) noexcept
            -> std::size_t {
            auto first = read_be<Id>(hash.data());
            auto second = read_be<Id>(hash.data() + 8);
            auto digest = mix(first ^ self.seed_) ^ mix(second ^ (self.seed_ * 0x9e3779b97f4a7c15ULL + 1));
            auto mask = self.buckets_.size() - 1;
            auto pos = static_cast<std::size_t>(digest) & mask;
            while (self.buckets_[pos] != no_slot && !crypto.equal(Bytes{self.users_[self.buckets_[pos]].digest}.first<16>(), hash))
                pos = (pos + 1) & mask;
            return pos;
        }

    public:
        [[nodiscard]] static auto create(Crypto crypto, Bytes primary, std::span<nx_listener_user const> users,
                                         bool overlay, bool native) -> Result<std::unique_ptr<Directory>> {
            auto directory = std::make_unique<Directory>();
            if (users.empty()) {
                if (overlay && !native) Histories::shared().publish({}, crypto.api.monotonic_ns(), false);
                return directory;
            }
            if (users.size() >= no_slot || users.size() > directory->buckets_.max_size() / 4)
                return std::unexpected(Error::full);
            std::array<Byte, 8> seed;
            if (auto rc = crypto.random(seed); !rc) return std::unexpected(rc.error());
            directory->seed_ = read_be<Id>(seed.data());
            directory->buckets_.resize(std::bit_ceil(users.size() * 2), no_slot);
            directory->users_.reserve(users.size());
            std::set<std::string_view> names;
            for (auto const& input : users) {
                if (!input.name || !input.length || input.length > 255 ||
                    !input.key.data || input.key.size != primary.size()) return std::unexpected(Error::invalid_key);
                std::string_view name(input.name, input.length);
                Bytes key(input.key.data, input.key.size);
                if (name.contains('\0') || !names.insert(name).second) return std::unexpected(Error::conflict);
                if (crypto.equal(key, primary)) {
                    // A shared live directory may contain a different
                    // listener's primary key. Skip it only for this overlay.
                    if (overlay) continue;
                    return std::unexpected(Error::conflict);
                }
                auto digest = crypto.identity<32>(key);
                if (!digest) return std::unexpected(digest.error());
                auto& bucket = directory->buckets_[directory->position(crypto, Bytes{*digest}.first<16>())];
                if (bucket != no_slot) {
                    if (overlay) continue;
                    return std::unexpected(Error::conflict);
                }
                bucket = static_cast<Slot>(directory->users_.size());
                auto& user = directory->users_.emplace_back(*digest, input.token, std::string(name));
                if (!native) user.key.emplace(*crypto.api.host->crypto, key);
            }
            if (!native)
                Histories::shared().publish(directory->users_, crypto.api.monotonic_ns(), !overlay);
            return directory;
        }

        [[nodiscard]] auto find(this Directory const& self, Crypto crypto, Bytes hash) noexcept -> User const* {
            if (self.users_.empty()) return nullptr;
            auto slot = self.buckets_[self.position(crypto, hash)];
            return slot == no_slot ? nullptr : &self.users_[slot];
        }
    };

    struct Users {
        Directory const* fixed = nullptr;
        std::shared_ptr<Directory const> dynamic;

        [[nodiscard]] explicit operator bool(this Users const& self) noexcept {
            return self.fixed || self.dynamic;
        }
        [[nodiscard]] auto find(this Users const& self, Crypto crypto, Block const& hash) noexcept -> User const* {
            if (self.fixed) {
                if (auto* user = self.fixed->find(crypto, hash)) return user;
            }
            return self.dynamic ? self.dynamic->find(crypto, hash) : nullptr;
        }
    };
}
