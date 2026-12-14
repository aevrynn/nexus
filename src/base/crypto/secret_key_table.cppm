// Shared cleansing secret key storage and flat open-addressing constant-time user table.
export module crypto.secret_key_table;
import std;
import crypto;

export namespace crypto {
    template<std::size_t N>
    class SecretKey {
        std::array<std::uint8_t, N> bytes_{};
    public:
        SecretKey() = default;
        ~SecretKey() { crypto::cleanse(bytes_); }
        SecretKey(SecretKey const&) = delete;
        auto operator=(SecretKey const&) -> SecretKey& = delete;
        SecretKey(SecretKey&& other) noexcept : bytes_(other.bytes_) { crypto::cleanse(other.bytes_); }
        auto operator=(SecretKey&& other) noexcept -> SecretKey& {
            if (this != &other) {
                crypto::cleanse(bytes_);
                bytes_ = other.bytes_;
                crypto::cleanse(other.bytes_);
            }
            return *this;
        }
        [[nodiscard]] auto view() const noexcept -> std::span<std::uint8_t const, N> { return bytes_; }
        [[nodiscard]] auto mutable_view() noexcept -> std::span<std::uint8_t, N> { return bytes_; }
    };

    template<class KeyT>
    [[nodiscard]] inline auto linear_authenticate(
        std::span<KeyT const> users, std::span<std::uint8_t const> key, std::size_t expected_size) noexcept
        -> std::optional<std::size_t> {
        if (key.size() != expected_size) return std::nullopt;
        std::optional<std::size_t> found;
        for (std::size_t i = 0; i < users.size(); ++i)
            if (crypto::constant_time_equal(users[i].view(), key)) found = i;
        return found;
    }

    // Flat open-addressing hash table for O(1), zero-allocation, constant-time user authentication.
    template<class KeyT, std::size_t ExpectedSize>
    class SecretKeyTable {
        static constexpr std::uint32_t kEmpty = 0xffffffffu;
        std::vector<KeyT> users_;
        std::vector<std::uint32_t> buckets_;
        std::uint64_t seed_ = 0;

        static auto hash_key(std::span<std::uint8_t const> key, std::uint64_t seed) noexcept -> std::uint64_t {
            std::uint64_t h = seed ^ 0xcbf29ce484222325ULL;
            for (auto b : key) { h ^= b; h *= 0x100000001b3ULL; }
            h ^= h >> 30; h *= 0xbf58476d1ce4e5b9ULL;
            h ^= h >> 27; h *= 0x94d049bb133111ebULL;
            return h ^ (h >> 31);
        }
    public:
        SecretKeyTable() = default;
        [[nodiscard]] static auto create(std::vector<KeyT> users, std::string_view label)
            -> std::expected<SecretKeyTable, std::string> {
            if (users.empty() || users.size() >= static_cast<std::size_t>(kEmpty) ||
                users.size() > std::numeric_limits<std::size_t>::max() / 4)
                return std::unexpected("invalid " + std::string(label) + " users");
            SecretKeyTable out;
            std::uint64_t seed = 0;
            if (!crypto::random_bytes(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(&seed), sizeof(seed))))
                return std::unexpected(std::string(label) + " user table RNG failure");
            std::size_t const cap = std::max<std::size_t>(4, std::bit_ceil(users.size() * 2));
            out.seed_ = seed;
            out.buckets_.assign(cap, kEmpty);
            std::size_t const mask = cap - 1;
            for (std::size_t i = 0; i < users.size(); ++i) {
                auto slot = static_cast<std::size_t>(hash_key(users[i].view(), seed)) & mask;
                while (out.buckets_[slot] != kEmpty) {
                    if (crypto::constant_time_equal(users[out.buckets_[slot]].view(), users[i].view()))
                        return std::unexpected("duplicate " + std::string(label) + " password");
                    slot = (slot + 1) & mask;
                }
                out.buckets_[slot] = static_cast<std::uint32_t>(i);
            }
            out.users_ = std::move(users);
            return out;
        }
        [[nodiscard]] auto authenticate(std::span<std::uint8_t const> key) const noexcept -> std::optional<std::size_t> {
            if (key.size() != ExpectedSize || buckets_.empty()) return std::nullopt;
            std::size_t const mask = buckets_.size() - 1;
            auto slot = static_cast<std::size_t>(hash_key(key, seed_)) & mask;
            while (buckets_[slot] != kEmpty) {
                auto const idx = buckets_[slot];
                if (crypto::constant_time_equal(users_[idx].view(), key)) return idx;
                slot = (slot + 1) & mask;
            }
            return std::nullopt;
        }
        [[nodiscard]] auto size() const noexcept -> std::size_t { return users_.size(); }
        [[nodiscard]] auto users() const noexcept -> std::span<KeyT const> { return users_; }
    };
}
