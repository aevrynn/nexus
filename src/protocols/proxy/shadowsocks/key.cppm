export module shadowsocks.key;
import std;
import containers.inplace_vector;
import boringssl;
export namespace shadowsocks {
    using KeyBytes=containers::inplace_vector<std::uint8_t,32>;
    enum class CipherMethod : std::uint8_t { aes, chacha20 };
    [[nodiscard]] auto transform_aes_block(std::span<std::uint8_t const> key,
        std::span<std::uint8_t const,16> block,bool encrypt) noexcept -> std::optional<std::array<std::uint8_t,16>>;

    // Pre-expanded AES-128/256 ECB encrypt+decrypt schedule for repeated header
    // transforms (e.g., SS-2022 UDP separate headers). Cleansed on destruction.
    class AesBlockKey {
        boringssl::AES_KEY encrypt_{};
        boringssl::AES_KEY decrypt_{};
        bool valid_=false;
    public:
        AesBlockKey() noexcept = default;
        ~AesBlockKey();
        AesBlockKey(AesBlockKey const&) = delete;
        auto operator=(AesBlockKey const&) -> AesBlockKey& = delete;
        AesBlockKey(AesBlockKey&&) = delete;
        auto operator=(AesBlockKey&&) -> AesBlockKey& = delete;
        [[nodiscard]] auto valid() const noexcept -> bool { return valid_; }
        auto clear() noexcept -> void;
        [[nodiscard]] auto reset(std::span<std::uint8_t const> key) noexcept -> bool;
        [[nodiscard]] auto encrypt_block(std::span<std::uint8_t const,16> in,
            std::span<std::uint8_t,16> out) const noexcept -> bool;
        [[nodiscard]] auto decrypt_block(std::span<std::uint8_t const,16> in,
            std::span<std::uint8_t,16> out) const noexcept -> bool;
    };

    enum class KeyError { invalid_key_length, invalid_salt_length };
    // Owns a 16- or 32-byte session key and clears it on destruction or move.
    class SessionKey {
        std::array<std::uint8_t,32> bytes_{};
        std::size_t size_=0;
        CipherMethod method_=CipherMethod::aes;
        [[nodiscard]] static auto derive_material(std::span<std::uint8_t const> key, std::span<std::uint8_t const> salt,CipherMethod method)
            -> std::expected<SessionKey,KeyError>;
    public:
        SessionKey() = default;
        ~SessionKey();
        SessionKey(SessionKey const&) = delete;
        auto operator=(SessionKey const&) -> SessionKey& = delete;
        SessionKey(SessionKey&&) noexcept;
        auto operator=(SessionKey&&) noexcept -> SessionKey&;
        [[nodiscard]] auto view() const noexcept -> std::span<std::uint8_t const> { return std::span{bytes_}.first(size_); }
        [[nodiscard]] auto method() const noexcept -> CipherMethod { return method_; }
        [[nodiscard]] static auto derive(std::span<std::uint8_t const> key, std::span<std::uint8_t const> salt,
                                         CipherMethod method=CipherMethod::aes)
            -> std::expected<SessionKey,KeyError>;
        // UDP derives from the eight-byte session ID, independent of key length.
        [[nodiscard]] static auto derive_udp(std::span<std::uint8_t const> key, std::span<std::uint8_t const,8> session_id)
            -> std::expected<SessionKey,KeyError>;
    };
}
