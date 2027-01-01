export module plugin.ssh.keys;
import std;
import plugin.ssh.wire;

export namespace ssh {
    enum class KeyKind { ed25519, ecdsa_p256, rsa };

    [[nodiscard]] auto sha256(Bytes input) noexcept -> Fingerprint;

    struct PrivateKey {
        KeyKind kind = KeyKind::ed25519;
        Buffer pub_blob;
        Buffer secret_raw;
        PrivateKey() = default;
        ~PrivateKey() { cleanse(secret_raw); }
        PrivateKey(PrivateKey const&) = delete;
        auto operator=(PrivateKey const&) -> PrivateKey& = delete;
        PrivateKey(PrivateKey&&) noexcept = default;
        auto operator=(PrivateKey&&) -> PrivateKey& = delete;

        [[nodiscard]] static auto parse(std::string_view pem, std::string_view passphrase = {})
            -> std::expected<PrivateKey, std::string>;

        [[nodiscard]] auto algorithm(this PrivateKey const& self) noexcept -> std::string_view {
            if (self.kind == KeyKind::ed25519) return "ssh-ed25519";
            if (self.kind == KeyKind::rsa) return "rsa-sha2-256";
            return "ecdsa-sha2-nistp256";
        }
        [[nodiscard]] auto sign(this PrivateKey const& self, Bytes message) -> std::expected<Buffer, std::string>;
    };

    struct ClientAuth {
        std::string user;
        Buffer password;
        std::optional<PrivateKey> private_key;
        std::vector<Fingerprint> host_key_sha256;
        std::string preferred_cipher;
        std::string client_version;
        std::uint32_t keepalive_interval_ms = 30000;
        ClientAuth() = default;
        ClientAuth(ClientAuth&&) noexcept = default;
        ClientAuth(ClientAuth const&) = delete;
        auto operator=(ClientAuth const&) -> ClientAuth& = delete;
        ~ClientAuth() { cleanse(password); }
    };

    [[nodiscard]] inline auto publickey_auth(Bytes session_id, std::string_view user, PrivateKey const& key)
        -> std::optional<Buffer> {
        auto request = auth_prefix(user, key.algorithm(), key.pub_blob);
        if (!request) return {};
        Writer sign_input(4 + session_id.size() + request->buf.size());
        sign_input.string(session_id).raw(request->buf);
        auto signature = key.sign(sign_input.buf);
        if (!signature) return {};
        request->string(*signature);
        return std::move(request->buf);
    }

    [[nodiscard]] auto verify_host_key(Bytes host_key, std::span<Fingerprint const> pins,
                                       Bytes exchange_hash, Bytes signature, std::string_view algorithm)
        -> std::expected<void, std::string>;

    // OpenBSD bcrypt_pbkdf for encrypted OpenSSH private keys.
    [[nodiscard]] auto bcrypt_pbkdf(Bytes password, Bytes salt, std::uint32_t rounds, std::span<Byte> output) -> bool;
}
