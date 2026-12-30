export module trojan.auth;
import std;
import trojan;
import crypto;
import crypto.secret_key_table;
import rulefile;

export namespace trojan {
    // A password hash is a reusable authentication secret. Retain it only in
    // the immutable profile and erase it on moves and destruction.
    class PasswordKey : public crypto::SecretKey<56> {
    public:
        static auto from_password(std::span<std::uint8_t const> password) -> std::expected<PasswordKey, std::string> {
            if (password.empty() || password.size() > 4096) return std::unexpected("invalid Trojan password length");
            auto const& api = descriptor();
            if (!api) return std::unexpected(api.error());
            auto digest = [](std::uint8_t const* data, std::size_t length, std::uint8_t* out) noexcept -> int {
                if (!data || !out) return -1;
                try {
                    auto hash = crypto::digest(crypto::Hash::sha224, {data, length});
                    if (!hash || hash->size() != 28) return -1;
                    std::copy_n(hash->data(), 28, out);
                    crypto::cleanse(*hash);
                    return 0;
                } catch (...) { return -1; }
            };
            PasswordKey result;
            if ((*api)->request->derive(digest, password.data(), password.size(), result.mutable_view().data()))
                return std::unexpected("cannot derive Trojan password key");
            return result;
        }
        static auto load(std::string_view path) -> std::expected<PasswordKey, std::string> {
            auto secret = rulefile::read_private_file(path);
            if (!secret) return std::unexpected("Trojan password file: " + secret.error());
            auto bytes = secret->bytes();
            if (!bytes.empty() && bytes.back() == '\n') {
                bytes = bytes.first(bytes.size() - 1);
                if (!bytes.empty() && bytes.back() == '\r') bytes = bytes.first(bytes.size() - 1);
            }
            return from_password({reinterpret_cast<std::uint8_t const*>(bytes.data()), bytes.size()});
        }
    };

    inline auto authenticate(std::span<PasswordKey const> users, std::span<std::uint8_t const> key) noexcept -> std::optional<std::size_t> {
        return crypto::linear_authenticate(users, key, 56);
    }

    class UserTable : public crypto::SecretKeyTable<PasswordKey, 56> {
        using Base = crypto::SecretKeyTable<PasswordKey, 56>;
        explicit UserTable(Base&& base) noexcept : Base(std::move(base)) {}
    public:
        UserTable() = default;
        [[nodiscard]] static auto create(std::vector<PasswordKey> users) -> std::expected<UserTable, std::string> {
            auto built = Base::create(std::move(users), "Trojan");
            if (!built) return std::unexpected(std::move(built.error()));
            return UserTable(std::move(*built));
        }
    };
}
