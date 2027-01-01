module;
#include "protocol_keyed.h"
export module plugin.sdk.box;
import std;

export namespace nexus::box {
    inline constexpr std::size_t nonce_size = 24;
    inline constexpr std::size_t tag_size = 16;
    inline constexpr std::size_t max_message_size = 1024 * 1024;
    enum class Error { invalid_key, invalid_nonce, invalid_length, capacity, overlap, authentication, peer, backend };

    namespace detail {
        using Input = std::span<std::uint8_t const>;
        using Output = std::span<std::uint8_t>;
        using Words = std::array<std::uint32_t, 16>;

        // Erase short-lived block state in the module. Never send the
        // working arrays through a host callback for every 64 bytes.
        template<class T, std::size_t N>
        struct Erase {
            std::array<T, N>& bytes;
            ~Erase() {
                auto* out = reinterpret_cast<volatile std::uint8_t*>(bytes.data());
                for (std::size_t i = 0; i < N * sizeof(T); ++i) out[i] = 0;
            }
        };

        [[nodiscard]] inline auto load(Input bytes) noexcept -> std::uint32_t {
            return std::uint32_t(bytes[0]) | (std::uint32_t(bytes[1]) << 8) |
                   (std::uint32_t(bytes[2]) << 16) | (std::uint32_t(bytes[3]) << 24);
        }

        inline auto store(Output output, std::uint32_t value) noexcept -> void {
            for (unsigned i = 0; i < 4; ++i)
                output[i] = static_cast<std::uint8_t>(value >> (i * 8));
        }

        inline auto quarter(std::uint32_t& a, std::uint32_t& b, std::uint32_t& c, std::uint32_t& d) noexcept -> void {
            b ^= std::rotl(a + d, 7);
            c ^= std::rotl(b + a, 9);
            d ^= std::rotl(c + b, 13);
            a ^= std::rotl(d + c, 18);
        }

        inline auto initialize(Words& state, std::span<std::uint8_t const, 32> key,
                               std::span<std::uint8_t const, 16> input) noexcept -> void {
            state[0] = 0x61707865;
            state[5] = 0x3320646e;
            state[10] = 0x79622d32;
            state[15] = 0x6b206574;
            for (unsigned i = 0; i < 4; ++i) {
                state[1 + i] = load(key.subspan(i * 4));
                state[11 + i] = load(key.subspan(16 + i * 4));
                state[6 + i] = load(input.subspan(i * 4));
            }
        }

        inline auto permute(Words& w) noexcept -> void {
            for (unsigned i = 0; i < 10; ++i) {
                quarter(w[0], w[4], w[8], w[12]);
                quarter(w[5], w[9], w[13], w[1]);
                quarter(w[10], w[14], w[2], w[6]);
                quarter(w[15], w[3], w[7], w[11]);
                quarter(w[0], w[1], w[2], w[3]);
                quarter(w[5], w[6], w[7], w[4]);
                quarter(w[10], w[11], w[8], w[9]);
                quarter(w[15], w[12], w[13], w[14]);
            }
        }

        inline auto hsalsa(std::span<std::uint8_t, 32> output, std::span<std::uint8_t const, 32> key,
                           std::span<std::uint8_t const, 16> input) noexcept -> void {
            Words words;
            Erase guard{words};
            initialize(words, key, input);
            permute(words);
            constexpr std::array<unsigned, 8> indexes{0, 5, 10, 15, 6, 7, 8, 9};
            for (unsigned i = 0; i < indexes.size(); ++i)
                store(output.subspan(i * 4), words[indexes[i]]);
        }

        class Cipher {
            Words initial_;
            Erase<std::uint32_t, 16> wipe_{initial_};
        public:
            Cipher(std::span<std::uint8_t const, 32> key,
                   std::span<std::uint8_t const, nonce_size> nonce) noexcept {
                std::array<std::uint8_t, 32> subkey;
                Erase guard{subkey};
                hsalsa(subkey, key, nonce.first<16>());
                std::array<std::uint8_t, 16> counter{};
                std::ranges::copy(nonce.last<8>(), counter.begin());
                initialize(initial_, subkey, counter);
            }
            Cipher(Cipher const&) = delete;
            auto operator=(Cipher const&) -> Cipher& = delete;

            auto block(this Cipher& self, std::span<std::uint8_t, 64> output, std::uint64_t number) noexcept -> void {
                self.initial_[8] = static_cast<std::uint32_t>(number);
                self.initial_[9] = static_cast<std::uint32_t>(number >> 32);
                Words words = self.initial_;
                Erase guard{words};
                permute(words);
                for (unsigned i = 0; i < words.size(); ++i)
                    store(output.subspan(i * 4), words[i] + self.initial_[i]);
            }

            auto apply(this Cipher& self, Output output, Input input,
                       std::span<std::uint8_t const, 64> first) noexcept -> void {
                auto count = std::min(std::size_t{32}, input.size());
                for (std::size_t i = 0; i < count; ++i) output[i] = input[i] ^ first[32 + i];
                if (count == input.size()) return;
                output = output.subspan(count);
                input = input.subspan(count);
                std::array<std::uint8_t, 64> stream;
                Erase guard{stream};
                for (std::uint64_t block = 1; !input.empty(); ++block) {
                    self.block(stream, block);
                    count = std::min(stream.size(), input.size());
                    for (std::size_t i = 0; i < count; ++i) output[i] = input[i] ^ stream[i];
                    output = output.subspan(count);
                    input = input.subspan(count);
                }
            }
        };

        [[nodiscard]] inline auto overlaps(Output output, Input input) noexcept -> bool {
            if (output.empty() || input.empty()) return false;
            auto first = reinterpret_cast<std::uintptr_t>(output.data());
            auto second = reinterpret_cast<std::uintptr_t>(input.data());
            return first <= second ? second - first < output.size() : first - second < input.size();
        }
    }

    // NaCl box compatibility. The caller supplies a unique nonce per message
    // under a shared key. Inputs and output must be disjoint. The host table
    // must have passed nx_key_services_valid and outlive the shared key.
    class SharedKey {
        std::array<std::uint8_t, 32> bytes_{};
        nx_key_services_v1 const* keys_{};
        explicit SharedKey(nx_key_services_v1 const& keys) noexcept : keys_(&keys) {}
    public:
        ~SharedKey() { clear(); }
        SharedKey(SharedKey const&) = delete;
        auto operator=(SharedKey const&) -> SharedKey& = delete;
        SharedKey(SharedKey&& other) noexcept : bytes_(other.bytes_), keys_(other.keys_) { other.clear(); }
        auto operator=(SharedKey&& other) noexcept -> SharedKey& {
            if (this != &other) {
                clear();
                bytes_ = other.bytes_;
                keys_ = other.keys_;
                other.clear();
            }
            return *this;
        }

        auto clear(this SharedKey& self) noexcept -> void {
            if (auto* keys = std::exchange(self.keys_, nullptr))
                keys->host->crypto->cleanse(self.bytes_.data(), self.bytes_.size());
        }

        [[nodiscard]] auto valid(this SharedKey const& self) noexcept -> bool { return self.keys_ != nullptr; }

        [[nodiscard]] static auto from_secretbox_key(nx_key_services_v1 const& keys, detail::Input key)
            noexcept -> std::expected<SharedKey, Error> {
            if (key.size() != 32) return std::unexpected(Error::invalid_key);
            SharedKey result(keys);
            std::ranges::copy(key, result.bytes_.begin());
            return result;
        }

        [[nodiscard]] static auto derive(nx_key_services_v1 const& keys, detail::Input local, detail::Input remote)
            noexcept -> std::expected<SharedKey, Error> {
            if (local.size() != 32 || remote.size() != 32) return std::unexpected(Error::invalid_key);
            std::array<std::uint8_t, 32> shared;
            detail::Erase guard{shared};
            if (keys.x25519(local.data(), remote.data(), shared.data())) return std::unexpected(Error::peer);
            SharedKey result(keys);
            constexpr std::array<std::uint8_t, 16> zeros{};
            detail::hsalsa(result.bytes_, shared, zeros);
            return result;
        }

        [[nodiscard]] auto seal_to(this SharedKey const& self, detail::Output output, detail::Input nonce,
                                   detail::Input plaintext) noexcept -> std::expected<std::size_t, Error> {
            if (!self.keys_) return std::unexpected(Error::invalid_key);
            if (nonce.size() != nonce_size) return std::unexpected(Error::invalid_nonce);
            if (plaintext.size() > max_message_size) return std::unexpected(Error::invalid_length);
            if (output.size() < plaintext.size() + tag_size) return std::unexpected(Error::capacity);
            auto destination = output.first(plaintext.size() + tag_size);
            if (detail::overlaps(destination, plaintext)) return std::unexpected(Error::overlap);
            detail::Cipher cipher(self.bytes_, nonce.first<nonce_size>());
            std::array<std::uint8_t, 64> first;
            detail::Erase guard{first};
            cipher.block(first, 0);
            auto ciphertext = destination.subspan(tag_size);
            cipher.apply(ciphertext, plaintext, first);
            if (self.keys_->poly1305(first.data(), {ciphertext.data(), ciphertext.size()}, destination.data()))
                return std::unexpected(Error::backend);
            return destination.size();
        }

        [[nodiscard]] auto open_to(this SharedKey const& self, detail::Output output, detail::Input nonce,
                                   detail::Input sealed) noexcept -> std::expected<std::size_t, Error> {
            if (!self.keys_) return std::unexpected(Error::invalid_key);
            if (nonce.size() != nonce_size) return std::unexpected(Error::invalid_nonce);
            if (sealed.size() < tag_size || sealed.size() - tag_size > max_message_size)
                return std::unexpected(Error::invalid_length);
            auto size = sealed.size() - tag_size;
            if (output.size() < size) return std::unexpected(Error::capacity);
            auto destination = output.first(size);
            if (detail::overlaps(destination, sealed)) return std::unexpected(Error::overlap);
            detail::Cipher cipher(self.bytes_, nonce.first<nonce_size>());
            std::array<std::uint8_t, 64> first;
            std::array<std::uint8_t, 16> tag;
            detail::Erase one{first};
            detail::Erase two{tag};
            cipher.block(first, 0);
            auto ciphertext = sealed.subspan(tag_size);
            if (self.keys_->poly1305(first.data(), {ciphertext.data(), ciphertext.size()}, tag.data()))
                return std::unexpected(Error::backend);
            if (!self.keys_->equal(tag.data(), sealed.data(), tag_size)) return std::unexpected(Error::authentication);
            cipher.apply(destination, ciphertext, first);
            return size;
        }
    };
}
