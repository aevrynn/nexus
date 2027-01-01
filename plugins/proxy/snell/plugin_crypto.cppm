module;
#include <nexus/protocol_keyed.h>

export module plugin.snell.crypto;
import std;
export import plugin.snell.shape;

// The bundled Argon2 build exports this prefixed symbol in this module only.
extern "C" auto nexus_snell_argon2id_hash_raw(std::uint32_t, std::uint32_t, std::uint32_t,
                                              void const*, std::size_t, void const*, std::size_t,
                                              void*, std::size_t) -> int;

export namespace snell {
    using Services = nx_key_services_v1;
    enum class Error { crypto, authentication, exhausted, size, malformed, truncated, policy, replay, full, window, capacity };
    template<class T> using Result = std::expected<T, Error>;
    enum class Format : Byte { legacy, shaped, unshaped, raw };

    [[nodiscard]] inline auto key_view(View bytes) noexcept -> nx_key_view {
        return {bytes.data(), bytes.size()};
    }
    inline auto cleanse(Services const& services, Buffer bytes) noexcept -> void {
        if (!bytes.empty()) services.host->crypto->cleanse(bytes.data(), bytes.size());
    }
    struct Wipe {
        Services const& services;
        Buffer bytes;
        ~Wipe() { cleanse(services, bytes); }
    };
    [[nodiscard]] inline auto random_bytes(Services const& services, Buffer bytes) noexcept -> Result<void> {
        if (services.host->secure_random(bytes.data(), bytes.size())) return std::unexpected(Error::crypto);
        return {};
    }

    // Grow only on demand, without initializing scratch that will be fully
    // overwritten by the next read or seal. No pointers escape an operation.
    class Scratch {
        std::unique_ptr<Byte[]> data_;
        std::size_t capacity_ = 0;
    public:
        [[nodiscard]] auto prefix(this Scratch& self, std::size_t count) noexcept -> Buffer {
            return {self.data_.get(), count};
        }
        [[nodiscard]] auto space(this Scratch& self, std::size_t count, std::size_t keep = 0) -> Buffer {
            if (self.capacity_ < count) {
                auto next = std::max(count, 2 * self.capacity_);
                auto buffer = std::make_unique_for_overwrite<Byte[]>(next);
                if (keep) std::memcpy(buffer.get(), self.data_.get(), keep);
                self.data_ = std::move(buffer);
                self.capacity_ = next;
            }
            return self.prefix(count);
        }
        auto reset(this Scratch& self) noexcept -> void {
            self.data_.reset();
            self.capacity_ = 0;
        }
    };

    // One key and little-endian nonce stream per direction of the *physical*
    // connection. No key schedules or allocations on ordinary records.
    class Cipher {
        Services const& services_;
        std::unique_ptr<nx_aead, decltype(nx_crypto_v1::destroy)> key_;
        std::array<Byte, 12> nonce_{};
        bool exhausted_ = false;

        [[nodiscard]] auto transform(this Cipher& self, bool seal, View input, View aad, Buffer output) noexcept
            -> Result<void> {
            if (self.exhausted_) return std::unexpected(Error::exhausted);
            auto apply = seal ? self.services_.seal_to : self.services_.open_to;
            auto rc = apply(self.key_.get(), key_view(self.nonce_), key_view(input), key_view(aad),
                            output.data(), output.size());
            if (rc) {
                self.exhausted_ = true;
                return std::unexpected(rc == NX_KEY_AUTH_FAILED ? Error::authentication : Error::crypto);
            }
            for (auto& b : self.nonce_) if (++b) return {};
            self.exhausted_ = true;
            return {};
        }
    public:
        explicit Cipher(Services const& services) noexcept : services_(services), key_(nullptr, services.host->crypto->destroy) {}
        Cipher(Cipher const&) = delete;
        auto operator=(Cipher const&) -> Cipher& = delete;

        [[nodiscard]] auto derive(this Cipher& self, View psk, Salt const& salt) noexcept -> Result<void> {
            std::array<Byte, 32> key;
            Wipe wipe{self.services_, key};
            if (nexus_snell_argon2id_hash_raw(3, 8, 1, psk.data(), psk.size(), salt.data(), salt.size(),
                                              key.data(), key.size())) return std::unexpected(Error::crypto);
            self.key_.reset(self.services_.host->crypto->create(NX_AES_128_GCM, key.data(), 16));
            if (!self.key_) return std::unexpected(Error::crypto);
            return {};
        }
        [[nodiscard]] auto seal(this Cipher& self, View plain, View aad, Buffer wire) noexcept -> Result<void> {
            return self.transform(true, plain, aad, wire);
        }
        [[nodiscard]] auto open(this Cipher& self, View wire, View aad, Buffer plain) noexcept -> Result<void> {
            return self.transform(false, wire, aad, plain);
        }
        [[nodiscard]] auto exhausted(this Cipher const& self) noexcept -> bool { return self.exhausted_; }
    };
}
