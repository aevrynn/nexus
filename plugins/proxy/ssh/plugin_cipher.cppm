module;
#include <nexus/protocol_keyed.h>
export module plugin.ssh.cipher;
import std;
import plugin.ssh.wire;

export namespace ssh {
    enum class CipherKind { none, chacha20_poly1305, aes256_gcm, aes128_gcm };

    inline constexpr std::string_view default_ciphers =
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com";
    inline constexpr auto aes_ciphers = default_ciphers.substr(default_ciphers.find(',') + 1);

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

    // A worker runs on one executor. Only packet padding draws from this
    // batch. Handshake cookies and ephemeral keys always use fresh calls.
    class PacketPadding {
        std::array<Byte, 256> bytes_;
        std::size_t left_ = 0;
    public:
        Services const& services;
        nx_openssh_chacha20_poly1305_v1 const* const chacha;
        PacketPadding(Services const& api, nx_openssh_chacha20_poly1305_v1 const* packets) noexcept
            : services(api), chacha(packets) {}
        PacketPadding(PacketPadding const&) = delete;
        auto operator=(PacketPadding const&) -> PacketPadding& = delete;
        ~PacketPadding() { cleanse(bytes_); }

        [[nodiscard]] auto fill(this PacketPadding& self, std::span<Byte> output) noexcept -> bool {
            if (output.size() > self.bytes_.size()) return false;
            if (self.left_ < output.size()) {
                self.left_ = 0;
                if (self.services.host->secure_random(self.bytes_.data(), self.bytes_.size())) return false;
                self.left_ = self.bytes_.size();
            }
            self.left_ -= output.size();
            std::memcpy(output.data(), self.bytes_.data() + self.left_, output.size());
            return true;
        }
    };

    // The packet owner reserves the entire encrypted frame. Authenticated
    // payload views remain valid until the owner consumes the receive span.
    class PacketCipher {
        PacketPadding& padding_;
        DirectionKeys keys_;
        nx_aead* aes_ = nullptr;
        std::uint32_t sequence_;
        std::uint32_t packets_ = 0;
        std::uint64_t bytes_ = 0;

        auto account(this PacketCipher& self, std::size_t bytes) noexcept -> void {
            ++self.sequence_;
            ++self.packets_;
            self.bytes_ += bytes;
            if (self.aes_) {
                for (std::size_t i = self.keys_.iv.size(); i > 4; --i)
                    if (++self.keys_.iv[i - 1]) break;
            }
        }

    public:
        explicit PacketCipher(PacketPadding& padding, std::uint32_t sequence = 0) noexcept
            : padding_(padding), sequence_(sequence) {}
        ~PacketCipher() { if (aes_) padding_.services.host->crypto->destroy(aes_); }
        PacketCipher(PacketCipher const&) = delete;
        auto operator=(PacketCipher const&) -> PacketCipher& = delete;

        [[nodiscard]] auto activate(this PacketCipher& self, DirectionKeys&& keys, bool strict) -> bool {
            if (keys.cipher == CipherKind::chacha20_poly1305 && !self.padding_.chacha) return false;
            auto const& api = *self.padding_.services.host->crypto;
            nx_aead* next = nullptr;
            if (keys.cipher == CipherKind::aes128_gcm || keys.cipher == CipherKind::aes256_gcm) {
                auto algorithm = keys.cipher == CipherKind::aes128_gcm ? NX_AES_128_GCM : NX_AES_256_GCM;
                next = api.create(algorithm, keys.key.data(), keys.key_bytes());
                if (!next) return false;
                cleanse(keys.key);
            }
            if (auto* previous = std::exchange(self.aes_, next)) api.destroy(previous);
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
            auto const& api = self.padding_.services;
            auto fail = [&] {
                api.host->crypto->cleanse(body.data(), body.size());
                return false;
            };
            if (!self.padding_.fill(body.last(pad))) return fail();

            auto const& keys = self.keys_;
            auto header = frame.first<4>();
            if (self.aes_) {
                if (api.seal_to(self.aes_, view(keys.iv), view(body), view(header), body.data(), length + 16))
                    return fail();
            } else if (keys.cipher == CipherKind::chacha20_poly1305) {
                if (self.padding_.chacha->seal_packet(keys.key.data(), self.sequence_, frame.data(), frame.size()))
                    return fail();
            }
            self.account(size);
            return true;
        }

        // nullopt is fatal. An empty view requests size bytes in total.
        // A nonempty view consumes exactly size bytes from the front.
        [[nodiscard]] auto open_prefix(this PacketCipher& self, std::span<Byte> frame, std::size_t& size)
            noexcept -> std::optional<Bytes> {
            if (self.packets_ >= packet_ceiling || self.bytes_ >= (1088ull << 20)) return {};
            if (frame.size() < 4) {
                size = 4;
                return Bytes{};
            }
            auto const& keys = self.keys_;
            auto overhead = 4 + self.tag_bytes();
            if (keys.cipher == CipherKind::chacha20_poly1305) {
                size = 0;
                auto result = self.padding_.chacha->open_prefix(keys.key.data(), self.sequence_, frame.data(),
                                                               frame.size(), 8, max_packet, &size);
                if (size < overhead + 8 || size > overhead + max_packet) return {};
                if (result == NX_READ_PREFIX && size > frame.size()) return Bytes{};
                if (result != NX_READY || size > frame.size()) return {};
            } else {
                auto length = read_be32(frame.first<4>());
                if (length < 8 || length > max_packet) return {};
                size = overhead + length;
                if (size > frame.size()) return Bytes{};
            }
            auto length = size - overhead;
            auto body = frame.subspan(4, length);
            if (self.aes_) {
                auto const& api = self.padding_.services;
                if (api.open_to(self.aes_, view(keys.iv), view(frame.subspan(4, size - 4)),
                                view(frame.first<4>()), body.data(), length)) return {};
            }
            auto pad = body.front();
            if (pad < 4 || 1u + pad >= length) return {};
            self.account(length);
            return body.subspan(1, length - 1 - pad);
        }
    };
}
