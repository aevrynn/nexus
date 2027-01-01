module;
#include <nexus/protocol_keyed.h>
export module plugin.vless.crypto;
import std;
import plugin.vless.wire;

export namespace nexus::vless::encryption {
    using Services = nx_key_services_v1;
    using Digest = std::array<Byte, 32>;
    using Ticket = std::array<Byte, 16>;
    using Mlkem = std::unique_ptr<nx_mlkem, decltype(Services::mlkem768_destroy)>;

    [[nodiscard]] inline auto view(Bytes input) noexcept -> nx_key_view {
        return {input.data(), input.size()};
    }

    template<std::size_t Size>
    class Secret {
        nx_crypto_v1 const& crypto_;
    public:
        std::array<Byte, Size> data{};
        explicit Secret(Services const& services) : crypto_(*services.host->crypto) {}
        ~Secret() { crypto_.cleanse(data.data(), Size); }
        Secret(Secret const&) = delete;
        auto operator=(Secret const&) -> Secret& = delete;
        Secret(Secret&& other) noexcept : crypto_(other.crypto_), data(other.data) {
            crypto_.cleanse(other.data.data(), Size);
        }
        auto operator=(Secret&&) -> Secret& = delete;
    };

    [[nodiscard]] inline auto random(Services const& services, Buffer output) -> bool {
        return services.host->secure_random(output.data(), output.size()) == 0;
    }

    [[nodiscard]] inline auto derive(Services const& services, Bytes context, Bytes key, Buffer result) -> bool {
        return services.blake3(reinterpret_cast<char const*>(context.data()), context.size(), view(key), {},
                               result.data(), result.size()) == 0;
    }

    // Mask ephemeral key shares or hash chains in one operation. Persistent
    // header masking retains the unused part of each counter block instead.
    [[nodiscard]] inline auto mask(Services const& services, Bytes key, Bytes iv, Buffer data) -> bool {
        Secret<32> derived(services);
        return derive(services, bytes("VLESS"), key, derived.data) &&
               services.aes_ctr(derived.data.data(), derived.data.size(), iv.data(), view(data), data.data()) == 0;
    }

    class Counter {
        Services const& services_;
        std::unique_ptr<nx_block_key, decltype(Services::destroy_aes)> key_;
        Secret<16> mask_;
        Ticket counter_{};
        std::size_t next_ = 16;
    public:
        explicit Counter(Services const& services)
            : services_(services), key_(nullptr, services.destroy_aes), mask_(services) {}
        [[nodiscard]] auto start(this Counter& self, Bytes key, Bytes iv) -> bool {
            Secret<32> derived(self.services_);
            if (!derive(self.services_, bytes("VLESS"), key, derived.data)) return false;
            self.key_.reset(self.services_.aes(derived.data.data(), derived.data.size(), 1));
            std::ranges::copy(iv, self.counter_.begin());
            self.next_ = self.mask_.data.size();
            return bool(self.key_);
        }
        [[nodiscard]] auto apply(this Counter& self, Buffer data) -> bool {
            if (!self.key_) return true;
            for (auto& byte : data) {
                if (self.next_ == self.mask_.data.size()) {
                    if (self.services_.block(self.key_.get(), self.counter_.data(), self.mask_.data.data()))
                        return false;
                    for (auto& item : std::views::reverse(self.counter_)) if (++item) break;
                    self.next_ = 0;
                }
                byte ^= self.mask_.data[self.next_++];
            }
            return true;
        }
    };

    class Cipher {
        Services const& services_;
        std::unique_ptr<nx_aead, decltype(nx_crypto_v1::destroy)> key_;
        std::array<Byte, 12> nonce_{};
        static constexpr auto final_nonce = std::array<Byte, 12>{
            255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255
        };
        [[nodiscard]] auto nonce(this Cipher& self, bool last) noexcept -> nx_key_view {
            if (last) return view(final_nonce);
            for (auto& item : std::views::reverse(self.nonce_)) if (++item) break;
            return view(self.nonce_);
        }
    public:
        explicit Cipher(Services const& services) : services_(services), key_(nullptr, services.host->crypto->destroy) {}
        [[nodiscard]] auto reset(this Cipher& self, Bytes context, Bytes key, std::uint32_t algorithm) -> bool {
            Secret<32> derived(self.services_);
            if (!derive(self.services_, context, key, derived.data)) return false;
            self.key_.reset(self.services_.host->crypto->create(algorithm, derived.data.data(), derived.data.size()));
            self.nonce_.fill(0);
            return bool(self.key_);
        }
        [[nodiscard]] auto rekey(this Cipher const& self) noexcept -> bool { return self.nonce_ == final_nonce; }
        [[nodiscard]] auto seal(this Cipher& self, Buffer output, Bytes plaintext, Bytes aad = {}, bool last = false)
            -> bool {
            return self.key_ && self.services_.seal_to(self.key_.get(), self.nonce(last), view(plaintext), view(aad),
                                                        output.data(), output.size()) == 0;
        }
        [[nodiscard]] auto open(this Cipher& self, Buffer output, Bytes ciphertext, Bytes aad = {}, bool last = false)
            -> bool {
            return self.key_ && self.services_.open_to(self.key_.get(), self.nonce(last), view(ciphertext), view(aad),
                                                        output.data(), output.size()) == 0;
        }
    };
}
