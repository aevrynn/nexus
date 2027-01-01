module;
#include <openssl/aead.h>
#include <openssl/chacha.h>
#include <openssl/mem.h>
#include <openssl/poly1305.h>
#include <openssl/rand.h>
export module plugin.ssh.cipher;
import std;
import plugin.ssh.wire;

export namespace ssh {
    enum class CipherKind { none, chacha20_poly1305, aes256_gcm, aes128_gcm };

    [[nodiscard]] inline auto parse_cipher_kind(std::string_view name) noexcept -> std::optional<CipherKind> {
        if (name == "chacha20-poly1305@openssh.com") return CipherKind::chacha20_poly1305;
        if (name == "aes256-gcm@openssh.com") return CipherKind::aes256_gcm;
        if (name == "aes128-gcm@openssh.com") return CipherKind::aes128_gcm;
        return {};
    }

    struct DirectionKeys {
        CipherKind cipher = CipherKind::none;
        std::array<Byte, 64> key{};
        std::array<Byte, 12> iv{};

        DirectionKeys() = default;
        DirectionKeys(DirectionKeys const&) = delete;
        auto operator=(DirectionKeys const&) -> DirectionKeys& = delete;
        DirectionKeys(DirectionKeys&&) noexcept = default;
        auto operator=(DirectionKeys&&) noexcept -> DirectionKeys& = default;
        ~DirectionKeys() {
            cleanse(key);
            cleanse(iv);
        }

        [[nodiscard]] auto key_bytes(this DirectionKeys const& self) noexcept -> std::size_t {
            switch (self.cipher) {
                case CipherKind::aes128_gcm: return 16;
                case CipherKind::aes256_gcm: return 32;
                case CipherKind::chacha20_poly1305: return 64;
                case CipherKind::none: return 0;
            }
            std::unreachable();
        }
    };

    // The packet owner reserves the entire encrypted frame. Authenticated
    // payload views remain valid until the owner consumes the receive span.
    class PacketCipher {
        using Nonce = std::array<Byte, 12>;
        using Tag = std::array<Byte, 16>;

        DirectionKeys keys_;
        std::unique_ptr<bssl::ScopedEVP_AEAD_CTX> aes_;
        std::uint32_t sequence_;
        std::uint32_t packets_ = 0;
        std::uint64_t bytes_ = 0;

        [[nodiscard]] auto nonce(this PacketCipher const& self) noexcept -> Nonce {
            Nonce n{};
            write_be32(std::span(n).last<4>(), self.sequence_);
            return n;
        }

        auto account(this PacketCipher& self, std::size_t bytes) noexcept -> void {
            ++self.sequence_;
            ++self.packets_;
            self.bytes_ += bytes;
            if (self.aes_) {
                for (std::size_t i = self.keys_.iv.size(); i > 4; --i)
                    if (++self.keys_.iv[i - 1]) break;
            }
        }

        [[nodiscard]] auto tag(this PacketCipher const& self, Nonce const& nonce, Bytes input) noexcept -> Tag {
            std::array<Byte, 32> otk{};
            CRYPTO_chacha_20(otk.data(), otk.data(), otk.size(), self.keys_.key.data(), nonce.data(), 0);
            poly1305_state poly;
            CRYPTO_poly1305_init(&poly, otk.data());
            cleanse(otk);
            CRYPTO_poly1305_update(&poly, input.data(), input.size());
            Tag mac;
            CRYPTO_poly1305_finish(&poly, mac.data());
            OPENSSL_cleanse(&poly, sizeof(poly));
            return mac;
        }

    public:
        explicit PacketCipher(std::uint32_t sequence = 0) noexcept : sequence_(sequence) {}
        PacketCipher(PacketCipher const&) = delete;
        auto operator=(PacketCipher const&) -> PacketCipher& = delete;

        [[nodiscard]] auto activate(this PacketCipher& self, DirectionKeys&& keys, bool strict) -> bool {
            if (keys.cipher == CipherKind::aes128_gcm || keys.cipher == CipherKind::aes256_gcm) {
                auto* algorithm = keys.cipher == CipherKind::aes128_gcm ? EVP_aead_aes_128_gcm() : EVP_aead_aes_256_gcm();
                auto aes = std::make_unique<bssl::ScopedEVP_AEAD_CTX>();
                if (!EVP_AEAD_CTX_init(aes->get(), algorithm, keys.key.data(), keys.key_bytes(), 16, nullptr))
                    return false;
                self.aes_ = std::move(aes);
                cleanse(keys.key);
            } else {
                self.aes_.reset();
            }
            self.keys_ = std::move(keys);
            if (strict) self.sequence_ = 0;
            self.packets_ = 0;
            self.bytes_ = 0;
            return true;
        }

        [[nodiscard]] auto tag_bytes(this PacketCipher const& self) noexcept -> std::size_t {
            return self.keys_.cipher == CipherKind::none ? 0u : 16u;
        }
        [[nodiscard]] auto used(this PacketCipher const& self) noexcept -> bool { return self.packets_ != 0; }

        [[nodiscard]] auto needs_rekey(this PacketCipher const& self, std::size_t next = 0) noexcept -> bool {
            constexpr std::uint64_t limit = std::uint64_t{1} << 30;
            return self.packets_ >= packet_ceiling - 65536 || self.bytes_ >= limit ||
                   (self.bytes_ && next > limit - self.bytes_);
        }

        [[nodiscard]] auto seal(this PacketCipher& self, Buffer& wire, Bytes payload,
                                 std::optional<std::uint32_t> peer = {}) -> bool {
            auto size = payload.size() + (peer ? data_header : 0);
            if (size > max_packet || self.packets_ >= packet_ceiling || self.bytes_ + size > (1088ull << 20))
                return false;
            auto block = self.aes_ ? 16u : 8u;
            auto pad = block - (size + 1 + (self.tag_bytes() ? 0 : 4)) % block;
            if (pad < 4) pad += block;
            auto length = 1 + size + pad;
            if (length > max_packet) return false;

            wire.resize(4 + length + self.tag_bytes());
            auto frame = std::span(wire);
            write_be32(frame.first<4>(), static_cast<std::uint32_t>(length));
            auto body = frame.subspan(4, length);
            body[0] = static_cast<Byte>(pad);
            if (peer) {
                body[1] = std::to_underlying(Message::data);
                write_be32(body.subspan<2, 4>(), *peer);
                write_be32(body.subspan<6, 4>(), static_cast<std::uint32_t>(payload.size()));
            }
            std::ranges::copy(payload, body.begin() + 1 + (peer ? data_header : 0));
            if (!RAND_bytes(body.last(pad).data(), pad)) {
                cleanse(body);
                return false;
            }

            auto const& keys = self.keys_;
            if (self.aes_) {
                std::size_t written = 0;
                if (!EVP_AEAD_CTX_seal(self.aes_->get(), body.data(), &written, length + 16,
                                       keys.iv.data(), keys.iv.size(), body.data(), length, wire.data(), 4) ||
                    written != length + 16) {
                    cleanse(body);
                    return false;
                }
            } else if (keys.cipher == CipherKind::chacha20_poly1305) {
                auto nonce = self.nonce();
                CRYPTO_chacha_20(frame.data(), frame.data(), 4, keys.key.data() + 32, nonce.data(), 0);
                CRYPTO_chacha_20(body.data(), body.data(), length, keys.key.data(), nonce.data(), 1);
                auto tag = self.tag(nonce, frame.first(4 + length));
                std::ranges::copy(tag, frame.last<16>().begin());
            }
            self.account(size);
            return true;
        }

        [[nodiscard]] auto length(this PacketCipher const& self, std::span<Byte const, 4> header) noexcept
            -> std::optional<std::size_t> {
            std::array<Byte, 4> plain;
            if (self.keys_.cipher == CipherKind::chacha20_poly1305) {
                auto nonce = self.nonce();
                CRYPTO_chacha_20(plain.data(), header.data(), 4, self.keys_.key.data() + 32, nonce.data(), 0);
                header = plain;
            }
            auto size = read_be32(header);
            if (size < 8 || size > max_packet) return {};
            return 4 + size + self.tag_bytes();
        }

        [[nodiscard]] auto open(this PacketCipher& self, std::span<Byte> frame) noexcept -> std::optional<Bytes> {
            if (self.packets_ >= packet_ceiling || self.bytes_ >= (1088ull << 20)) return {};
            auto const& keys = self.keys_;
            auto length = frame.size() - 4 - self.tag_bytes();
            auto body = frame.subspan(4, length);
            if (self.aes_) {
                std::size_t written = 0;
                if (!EVP_AEAD_CTX_open(self.aes_->get(), body.data(), &written, length,
                                       keys.iv.data(), keys.iv.size(), body.data(), length + 16, frame.data(), 4) ||
                    written != length) return {};
            } else if (keys.cipher == CipherKind::chacha20_poly1305) {
                auto nonce = self.nonce();
                auto expected = self.tag(nonce, frame.first(4 + length));
                if (CRYPTO_memcmp(expected.data(), frame.last<16>().data(), expected.size())) return {};
                CRYPTO_chacha_20(body.data(), body.data(), length, keys.key.data(), nonce.data(), 1);
            }
            auto pad = body.front();
            if (pad < 4 || 1u + pad >= length) return {};
            self.account(length);
            return body.subspan(1, length - 1 - pad);
        }
    };
}
