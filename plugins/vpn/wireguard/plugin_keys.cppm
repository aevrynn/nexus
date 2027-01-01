module;
#include <nexus/protocol_keyed.h>
export module plugin.wireguard.keys;
import std;
import plugin.wireguard.packet;
import plugin.wireguard.blake2s;

export namespace wireguard {
    namespace crypto {
        using Services = nx_key_services_v1;
        using Output = std::span<std::uint8_t>;

        // Fixed-size secrets and intermediate BLAKE2s inputs are erased locally.
        inline auto cleanse(Output bytes) noexcept -> void { blake2s::detail::erase(bytes); }
        inline auto constant_time_equal(Services const& services, Bytes a, Bytes b) noexcept -> bool {
            return a.size() == b.size() && services.equal(a.data(), b.data(), a.size()) == 1;
        }
        [[nodiscard]] inline auto random(Services const& services, Output output) noexcept -> bool {
            return services.host->secure_random(output.data(), output.size()) == 0;
        }
    }
    template<std::size_t N>
    class Secret {
        std::array<std::uint8_t,N> bytes_{};
    public:
        Secret()=default;
        explicit Secret(std::span<std::uint8_t const,N> bytes) noexcept { std::ranges::copy(bytes,bytes_.begin()); }
        ~Secret() { clear(); }
        Secret(Secret const&)=delete;
        auto operator=(Secret const&) -> Secret& = delete;
        Secret(Secret&& other) noexcept : bytes_(other.bytes_) { other.clear(); }
        auto operator=(Secret&& other) noexcept -> Secret& {
            if (this!=&other) { clear(); bytes_=other.bytes_; other.clear(); } return *this;
        }
        auto view(this Secret const& self) noexcept -> std::span<std::uint8_t const,N> { return self.bytes_; }
        auto writable(this Secret& self) noexcept -> std::span<std::uint8_t,N> { return self.bytes_; }
        auto clear(this Secret& self) noexcept -> void { crypto::cleanse(self.bytes_); }
    };
    using SecretKey=Secret<32>;
}

export namespace wireguard::crypto {
    class X25519Private {
        Services const* services_;
        SecretKey key_;
    public:
        X25519Private(Services const& services, SecretKey key) noexcept : services_(&services), key_(std::move(key)) {}
        X25519Private(X25519Private const&) = delete;
        auto operator=(X25519Private const&) -> X25519Private& = delete;
        X25519Private(X25519Private&& other) noexcept
            : services_(std::exchange(other.services_, nullptr)), key_(std::move(other.key_)) {}
        auto operator=(X25519Private&&) -> X25519Private& = delete;
        auto services(this X25519Private const& self) noexcept -> Services const& { return *self.services_; }

        [[nodiscard]] auto duplicate(this X25519Private const& self) noexcept -> X25519Private {
            return X25519Private(*self.services_, SecretKey(self.key_.view()));
        }

        [[nodiscard]] auto public_key(this X25519Private const& self) noexcept -> std::expected<Key, Error> {
            Key result;
            if (!self.services_ || self.services_->x25519_public(self.key_.view().data(), result.data()))
                return std::unexpected(Error::invalid_key);
            return result;
        }
        [[nodiscard]] auto agree(this X25519Private const& self, Key const& peer) noexcept
            -> std::expected<SecretKey, Error> {
            SecretKey result;
            if (!self.services_ || self.services_->x25519(self.key_.view().data(), peer.data(), result.writable().data()))
                return std::unexpected(Error::invalid_key);
            return result;
        }
    };

    enum class Aead : std::uint32_t {
        chacha20_poly1305 = NX_CHACHA20_POLY1305,
        xchacha20_poly1305 = NX_XCHACHA20_POLY1305
    };

    // The host creates and releases the reusable AEAD context. The plugin
    // controls nonce, associated data, session lifetime and replay state.
    class AeadContext {
        Services const* services_{};
        nx_aead* value_{};

        static auto view(Bytes b) noexcept -> nx_key_view { return {b.data(), b.size()}; }
    public:
        AeadContext() = default;
        AeadContext(AeadContext const&) = delete;
        auto operator=(AeadContext const&) -> AeadContext& = delete;
        AeadContext(AeadContext&& other) noexcept
            : services_(other.services_), value_(std::exchange(other.value_, nullptr)) {}
        auto operator=(AeadContext&& other) noexcept -> AeadContext& {
            if (this != &other) {
                close();
                services_ = other.services_;
                value_ = std::exchange(other.value_, nullptr);
            }
            return *this;
        }
        ~AeadContext() { close(); }
        auto close(this AeadContext& self) noexcept -> void {
            if (self.value_) self.services_->host->crypto->destroy(std::exchange(self.value_, nullptr));
        }
        [[nodiscard]] auto prepare(this AeadContext& self, Services const& services, Aead algorithm,
                                   std::span<std::uint8_t const, 32> key) noexcept -> bool {
            if (self.value_) return true;
            self.services_ = &services;
            self.value_ = services.host->crypto->create(static_cast<std::uint32_t>(algorithm), key.data(), key.size());
            return self.value_ != nullptr;
        }
        [[nodiscard]] auto seal_to(this AeadContext const& self, Output out, Bytes nonce, Bytes in, Bytes aad = {}) noexcept
            -> std::expected<void, Error> {
            if (self.services_->seal_to(self.value_, view(nonce), view(in), view(aad), out.data(), out.size()))
                return std::unexpected(Error::backend);
            return {};
        }
        [[nodiscard]] auto open_to(this AeadContext const& self, Output out, Bytes nonce, Bytes in, Bytes aad = {}) noexcept
            -> std::expected<void, Error> {
            auto status = self.services_->open_to(self.value_, view(nonce), view(in), view(aad), out.data(), out.size());
            if (status) {
                if (!out.empty()) self.services_->host->crypto->cleanse(out.data(), out.size());
                return std::unexpected(status == NX_KEY_AUTH_FAILED ? Error::authentication : Error::backend);
            }
            return {};
        }
    };

    [[nodiscard]] inline auto seal_to(Services const& services, Aead algorithm, SecretKey const& key, Output output,
                                      Bytes nonce, Bytes input, Bytes aad) noexcept -> std::expected<void, Error> {
        AeadContext context;
        if (!context.prepare(services, algorithm, key.view())) return std::unexpected(Error::backend);
        return context.seal_to(output, nonce, input, aad);
    }
    [[nodiscard]] inline auto open_to(Services const& services, Aead algorithm, SecretKey const& key, Output output,
                                      Bytes nonce, Bytes input, Bytes aad) noexcept -> std::expected<void, Error> {
        AeadContext context;
        if (!context.prepare(services, algorithm, key.view())) return std::unexpected(Error::backend);
        return context.open_to(output, nonce, input, aad);
    }
}
