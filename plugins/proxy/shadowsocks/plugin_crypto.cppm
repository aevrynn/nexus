module;
#include <nexus/protocol_keyed.h>
export module plugin.shadowsocks.crypto;
import std;
import plugin.shadowsocks.clock;
import plugin.shadowsocks.wire;

export namespace ss2022 {
    [[nodiscard]] inline auto view(Bytes bytes) noexcept -> nx_key_view {
        return {bytes.data(), bytes.size()};
    }

    // The allocator and destructor for each opaque handle belong to the
    // provider that returned it. Handles never leave their owning module.
    template<class T>
    struct Release {
        void (*destroy)(T*) = nullptr;
        auto operator()(this Release const& self, T* value) noexcept -> void { self.destroy(value); }
    };
    using Aead = std::unique_ptr<nx_aead, Release<nx_aead>>;
    using Aes = std::unique_ptr<nx_block_key, Release<nx_block_key>>;

    class Secret {
        nx_crypto_v1 const& owner_;
        std::array<Byte, 32> bytes_{};
        std::size_t size_;

    public:
        Secret(nx_crypto_v1 const& owner, std::size_t size) : owner_(owner), size_(size) {}
        Secret(nx_crypto_v1 const& owner, Bytes key) : Secret(owner, key.size()) {
            std::memcpy(bytes_.data(), key.data(), size_);
        }
        Secret(Secret const&) = delete;
        Secret(Secret&&) = default;
        ~Secret() { owner_.cleanse(bytes_.data(), bytes_.size()); }

        [[nodiscard]] auto get(this Secret const& self) noexcept -> Bytes {
            return Bytes{self.bytes_}.first(self.size_);
        }
        [[nodiscard]] auto output(this Secret& self) noexcept -> Writable {
            return Writable{self.bytes_}.first(self.size_);
        }
    };

    struct Crypto {
        nx_key_services_v1 const& api;
        std::uint32_t algorithm;

        [[nodiscard]] static auto resolve(nx_key_services_v1 const& services, std::string_view method)
            -> Result<Crypto> {
            if (method == "2022-blake3-aes-128-gcm") return Crypto{services, NX_AES_128_GCM};
            if (method == "2022-blake3-aes-256-gcm") return Crypto{services, NX_AES_256_GCM};
            if (method == "2022-blake3-chacha20-poly1305") return Crypto{services, NX_CHACHA20_POLY1305};
            return std::unexpected(Error::invalid_key);
        }

        [[nodiscard]] auto width(this Crypto self) noexcept -> std::size_t {
            return self.algorithm == NX_AES_128_GCM ? 16 : 32;
        }
        [[nodiscard]] auto chacha(this Crypto self) noexcept -> bool { return self.algorithm == NX_CHACHA20_POLY1305; }
        [[nodiscard]] auto copy(this Crypto self, Bytes key) -> Secret { return {*self.api.host->crypto, key}; }

        [[nodiscard]] auto equal(this Crypto self, Bytes a, Bytes b) noexcept -> bool {
            return a.size() == b.size() && self.api.equal(a.data(), b.data(), a.size());
        }
        [[nodiscard]] auto random(this Crypto self, Writable bytes) noexcept -> Result<void> {
            if (self.api.host->secure_random(bytes.data(), bytes.size())) return std::unexpected(Error::random);
            return {};
        }
        [[nodiscard]] auto unique_id(this Crypto self) noexcept -> Result<Id> {
            Id result;
            if (self.api.unique_id(&result)) return std::unexpected(Error::random);
            return result;
        }
        [[nodiscard]] auto time(this Crypto self) noexcept -> Result<Id> {
            auto wall = nx_key_wall_seconds(&self.api);
            if (wall < 0) return std::unexpected(Error::reversed);
            return static_cast<Id>(wall);
        }
        [[nodiscard]] auto sample(this Crypto self) noexcept -> Result<Stamp> {
            auto tick = self.api.monotonic_ns();
            auto wall = self.time();
            if (!wall) return std::unexpected(wall.error());
            return Stamp{tick, *wall};
        }

        template<std::size_t Width = 16>
        [[nodiscard]] auto identity(this Crypto self, Bytes key) noexcept -> Result<std::array<Byte, Width>> {
            std::array<Byte, Width> hash;
            if (self.api.blake3(nullptr, 0, view(key), {}, hash.data(), hash.size()))
                return std::unexpected(Error::backend);
            return hash;
        }
        [[nodiscard]] auto session(this Crypto self, Bytes key, Bytes salt) -> Aead {
            constexpr std::string_view label = "shadowsocks 2022 session subkey";
            auto const& provider = *self.api.host->crypto;
            Secret derived(provider, key.size());
            if (self.api.blake3(label.data(), label.size(), view(key), view(salt),
                                derived.output().data(), key.size())) return {};
            auto* handle = provider.create(self.algorithm, derived.get().data(), key.size());
            return {handle, Release<nx_aead>{provider.destroy}};
        }
        [[nodiscard]] auto datagram_key(this Crypto self, Bytes key) -> Aead {
            auto const& provider = *self.api.host->crypto;
            auto* handle = provider.create(NX_XCHACHA20_POLY1305, key.data(), key.size());
            return {handle, Release<nx_aead>{provider.destroy}};
        }
        [[nodiscard]] auto block_key(this Crypto self, Bytes key, bool encrypt) -> Aes {
            auto* handle = self.api.aes(key.data(), key.size(), encrypt);
            return {handle, Release<nx_block_key>{self.api.destroy_aes}};
        }
        [[nodiscard]] auto stream_identity(this Crypto self, Bytes key, Bytes salt, bool encrypt,
                                           Bytes input, Writable output) -> Result<void> {
            constexpr std::string_view label = "shadowsocks 2022 identity subkey";
            Secret derived(*self.api.host->crypto, key.size());
            if (self.api.blake3(label.data(), label.size(), view(key), view(salt),
                                derived.output().data(), key.size())) return std::unexpected(Error::backend);
            auto ctx = self.block_key(derived.get(), encrypt);
            if (!ctx) return std::unexpected(Error::backend);
            return self.transform(ctx, input, output);
        }
        [[nodiscard]] auto transform(this Crypto self, Aes const& ctx, Bytes input, Writable output) noexcept
            -> Result<void> {
            if (self.api.block(ctx.get(), input.data(), output.data())) return std::unexpected(Error::backend);
            return {};
        }

        [[nodiscard]] auto seal(this Crypto self, Aead const& key, Bytes nonce, Bytes prefix,
                                Bytes data, Writable destination) noexcept -> Result<void> {
            if (self.api.seal_parts(key.get(), view(nonce), view(prefix), view(data),
                                    destination.data(), destination.size())) return std::unexpected(Error::backend);
            return {};
        }
        [[nodiscard]] auto open(this Crypto self, Aead const& key, Bytes nonce, Bytes input,
                                Writable destination) noexcept -> Result<void> {
            auto rc = self.api.open_to(key.get(), view(nonce), view(input), {}, destination.data(), destination.size());
            if (!rc) return {};
            return std::unexpected(rc == NX_KEY_AUTH_FAILED ? Error::authentication : Error::backend);
        }
    };
}
