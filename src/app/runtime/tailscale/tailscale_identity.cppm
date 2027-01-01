export module cli.tailscale_identity;
import std;
import crypto;

export namespace cli::tailscale_identity {
    class PrivateRecord {
        std::array<std::uint8_t,32> bytes_{};
    public:
        PrivateRecord()=default;
        PrivateRecord(PrivateRecord const&)=delete;
        auto operator=(PrivateRecord const&) -> PrivateRecord& = delete;
        PrivateRecord(PrivateRecord&& other) noexcept : bytes_(other.bytes_) { other.clear(); }
        auto operator=(PrivateRecord&& other) noexcept -> PrivateRecord& {
            if (this!=&other) { bytes_=other.bytes_; other.clear(); }
            return *this;
        }
        ~PrivateRecord() { clear(); }
        auto clear(this PrivateRecord& self) noexcept -> void { crypto::cleanse(self.bytes_); }
        auto writable(this PrivateRecord& self) noexcept -> std::span<std::uint8_t,32> { return self.bytes_; }
        auto view(this PrivateRecord const& self) noexcept -> std::span<std::uint8_t const,32> { return self.bytes_; }
    };
    struct Keys {
        PrivateRecord machine, node;
        std::intptr_t handle = -1;
        Keys() = default;
        Keys(Keys const&) = delete;
        auto operator=(Keys const&) -> Keys& = delete;
        Keys(Keys&&) noexcept;
        auto operator=(Keys&&) noexcept -> Keys&;
        ~Keys();
    };

    // A normal endpoint keeps both private identities in one atomic record.
    // Offline validation checks the directory and any existing key record.
    auto load(std::string_view state_dir, bool ephemeral, bool check)
        -> std::expected<Keys, std::string>;
}
