export module snell.users;
import std;
import crypto;
import utility;
import snell.record;

export namespace snell {
    struct SnellUser {
        std::string name;
        Bytes userkey;
    };

    struct UserMatch {
        std::size_t index = 0;
        std::string_view name;
    };

    enum class UserTableError {
        no_users,
        empty_userkey,
        userkey_too_long,
        duplicate_userkey,
    };

    // Constant-time-verified multi-user credential table for Snell v5/v6 servers.
    // Indexed by keyed SipHash24 open addressing with fixed-size 256-byte
    // constant-time comparison on candidate slots.
    class UserTable {
        struct Entry {
            std::string name;
            std::array<std::uint8_t, 256> padded{};
            Entry() = default;
            ~Entry() { crypto::cleanse(padded); }
            Entry(Entry const&) = delete;
            auto operator=(Entry const&) -> Entry& = delete;
            Entry(Entry&& other) noexcept : name(std::move(other.name)), padded(other.padded) {
                crypto::cleanse(other.padded);
            }
            auto operator=(Entry&& other) noexcept -> Entry& {
                if (this != &other) {
                    crypto::cleanse(padded);
                    name = std::move(other.name);
                    padded = other.padded;
                    crypto::cleanse(other.padded);
                }
                return *this;
            }
        };

        static auto hash_padded(std::array<std::uint8_t, 16> const& key,
                                std::span<std::uint8_t const, 256> buf) noexcept -> std::size_t {
            utility::SipHash24 h(key);
            h.mix_bytes(buf);
            return static_cast<std::size_t>(h.finish());
        }

        static constexpr std::uint32_t kEmpty = std::numeric_limits<std::uint32_t>::max();
        std::vector<Entry> entries_;
        std::vector<std::uint32_t> buckets_;
        std::array<std::uint8_t, 16> hash_key_{};
        UserTable(std::vector<Entry> entries, std::vector<std::uint32_t> buckets, std::array<std::uint8_t, 16> key) noexcept
            : entries_(std::move(entries)), buckets_(std::move(buckets)), hash_key_(key) {}

    public:
        UserTable() = default;
        ~UserTable() { crypto::cleanse(hash_key_); }
        UserTable(UserTable const&) = delete;
        auto operator=(UserTable const&) -> UserTable& = delete;
        UserTable(UserTable&& o) noexcept
            : entries_(std::move(o.entries_)), buckets_(std::move(o.buckets_)), hash_key_(o.hash_key_) {
            crypto::cleanse(o.hash_key_);
        }
        auto operator=(UserTable&& o) noexcept -> UserTable& {
            if (this != &o) {
                crypto::cleanse(hash_key_);
                entries_ = std::move(o.entries_); buckets_ = std::move(o.buckets_); hash_key_ = o.hash_key_;
                crypto::cleanse(o.hash_key_);
            }
            return *this;
        }

        [[nodiscard]] static auto create(std::span<SnellUser const> users)
            -> std::expected<UserTable, UserTableError> {
            if (users.empty()) return std::unexpected(UserTableError::no_users);
            std::array<std::uint8_t, 16> hkey{};
            struct CleanseKey { std::array<std::uint8_t, 16>& k; ~CleanseKey() { crypto::cleanse(k); } } ck{hkey};
            if (!crypto::random_bytes(hkey)) {
                auto mix64 = [](std::uint64_t x) noexcept {
                    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
                    x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
                    return x ^ (x >> 31);
                };
                auto t = static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
                std::uint64_t k[2]{mix64(t ^ reinterpret_cast<std::uintptr_t>(&hkey)), mix64(t ^ 0x9e3779b97f4a7c15ull)};
                std::memcpy(hkey.data(), k, 16);
            }
            std::size_t const bsz = std::bit_ceil(std::max<std::size_t>(16, users.size() * 2));
            std::size_t const mask = bsz - 1;
            std::vector<std::uint32_t> buckets(bsz, kEmpty);
            std::vector<Entry> entries;
            entries.reserve(users.size());
            for (auto const& user : users) {
                if (user.userkey.empty()) return std::unexpected(UserTableError::empty_userkey);
                if (user.userkey.size() > 255) return std::unexpected(UserTableError::userkey_too_long);
                Entry entry;
                entry.name = user.name;
                entry.padded[0] = static_cast<std::uint8_t>(user.userkey.size());
                std::ranges::copy(user.userkey, entry.padded.begin() + 1);
                auto pos = hash_padded(hkey, entry.padded) & mask;
                while (buckets[pos] != kEmpty) {
                    if (crypto::constant_time_equal(entries[buckets[pos]].padded, entry.padded))
                        return std::unexpected(UserTableError::duplicate_userkey);
                    pos = (pos + 1) & mask;
                }
                buckets[pos] = static_cast<std::uint32_t>(entries.size());
                entries.push_back(std::move(entry));
            }
            return UserTable(std::move(entries), std::move(buckets), hkey);
        }

        [[nodiscard]] static auto create_owning(std::vector<SnellUser> users)
            -> std::expected<UserTable, UserTableError> {
            struct CleanseInput {
                std::vector<SnellUser>& list;
                ~CleanseInput() {
                    for (auto& user : list) crypto::cleanse(user.userkey);
                }
            } cleanse{users};
            return create(std::span<SnellUser const>(users));
        }

        [[nodiscard]] auto empty() const noexcept -> bool { return entries_.empty(); }
        [[nodiscard]] auto size() const noexcept -> std::size_t { return entries_.size(); }

        [[nodiscard]] auto user_name(std::size_t index) const noexcept -> std::string_view {
            return index < entries_.size() ? std::string_view(entries_[index].name) : std::string_view{};
        }

        [[nodiscard]] auto authenticate(View candidate) const noexcept -> std::optional<UserMatch> {
            if (entries_.empty() || buckets_.empty() || candidate.size() > 255) return std::nullopt;
            std::array<std::uint8_t, 256> probe{};
            struct CleanseProbe {
                std::array<std::uint8_t, 256>& buffer;
                ~CleanseProbe() { crypto::cleanse(buffer); }
            } cleanse{probe};
            probe[0] = static_cast<std::uint8_t>(candidate.size());
            std::ranges::copy(candidate, probe.begin() + 1);

            auto const mask = buckets_.size() - 1;
            auto pos = hash_padded(hash_key_, probe) & mask;
            for (std::size_t step = 0; step < buckets_.size() && buckets_[pos] != kEmpty; ++step) {
                auto const idx = buckets_[pos];
                if (crypto::constant_time_equal(entries_[idx].padded, probe))
                    return UserMatch{idx, entries_[idx].name};
                pos = (pos + 1) & mask;
            }
            return std::nullopt;
        }
    };
}
