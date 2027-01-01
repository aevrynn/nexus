module;
#include <nexus/protocol_keyed.h>
export module plugin.ssh.kex;
import std;
import plugin.ssh.wire;
import plugin.ssh.keys;
import plugin.ssh.cipher;

export namespace ssh {
    inline constexpr std::string_view default_ciphers =
        "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com";

    [[nodiscard]] inline auto client_banner(Services const& services) -> std::string {
        std::array<Byte, 2> random{};
        if (services.host->secure_random(random.data(), random.size())) return "SSH-2.0-OpenSSH_9.6";
        std::string banner{"SSH-2.0-OpenSSH_"};
        banner.push_back(static_cast<char>('8' + (random[0] & 1)));
        banner.push_back('.');
        banner.push_back(static_cast<char>('0' + random[1] % 10));
        return banner;
    }

    class KeyExchange {
        static constexpr std::string_view kex = "curve25519-sha256";
        static constexpr std::string_view strict_client = "curve25519-sha256,kex-strict-c-v00@openssh.com";
        static constexpr std::string_view strict_server = "kex-strict-s-v00@openssh.com";
        static constexpr std::string_view host_keys =
            "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256";
        static constexpr std::string_view macs = "hmac-sha2-256,hmac-sha2-512";

        Services const& services_;
        Buffer local_, remote_;
        std::string_view host_algorithm_;
        std::array<Byte, 32> private_key_{}, public_key_{};
        DirectionKeys tx_, rx_;
        bool skip_guess_ = false, strict_ = false;

        [[nodiscard]] static auto common(std::string_view local, std::string_view remote) noexcept
            -> std::string_view {
            for (auto preferred : local | std::views::split(',')) {
                if (preferred.empty()) continue;
                std::string_view name(preferred);
                for (auto offered : remote | std::views::split(','))
                    if (name == std::string_view(offered)) return name;
            }
            return {};
        }

        // RFC 4253 section 7.2. A direction needs at most two SHA-256
        // outputs. Keep the shared secret and every expansion on the stack.
        static auto derive(Services const& services, Bytes secret, Fingerprint const& hash,
                           Fingerprint const& session, char letter, std::span<Byte> output) noexcept -> bool {
            std::array<Byte, 4 + 33 + 32 + 33> data;
            Wipe wipe{data};
            while (!secret.empty() && secret.front() == 0) secret = secret.subspan(1);
            bool sign_byte = !secret.empty() && (secret.front() & 0x80);
            auto count = secret.size() + sign_byte;
            write_be32(std::span(data).first<4>(), static_cast<std::uint32_t>(count));
            if (sign_byte) data[4] = 0;
            std::ranges::copy(secret, data.begin() + 4 + sign_byte);
            std::ranges::copy(hash, data.begin() + 4 + count);
            auto offset = 4 + count + hash.size();
            data[offset] = static_cast<Byte>(letter);
            std::ranges::copy(session, data.begin() + offset + 1);
            Fingerprint digest;
            Wipe wipe_digest{digest};
            if (!sha256(services, std::span(data).first(offset + 33), digest)) return false;
            std::copy_n(digest.begin(), std::min(output.size(), digest.size()), output.begin());
            if (output.size() == 64) {
                std::ranges::copy(digest, data.begin() + offset);
                if (!sha256(services, std::span(data).first(offset + digest.size()), digest)) return false;
                std::ranges::copy(digest, output.begin() + 32);
            }
            return true;
        }

    public:
        explicit KeyExchange(Services const& services) noexcept : services_(services) {}
        KeyExchange(KeyExchange const&) = delete;
        auto operator=(KeyExchange const&) -> KeyExchange& = delete;
        ~KeyExchange() { cleanse(private_key_); }

        [[nodiscard]] auto offer(this KeyExchange& self, std::string_view ciphers, bool initial)
            -> std::optional<Bytes> {
            std::array<Byte, 16> cookie{};
            if (self.services_.host->secure_random(cookie.data(), cookie.size())) return {};
            Writer body(256 + ciphers.size() * 2);
            body.message(Message::kexinit).raw(cookie).string(initial ? strict_client : kex).string(host_keys)
                .string(ciphers).string(ciphers).string(macs).string(macs).string("none").string("none")
                .u32(0).u32(0).byte(0).u32(0);
            self.local_ = std::move(body.buf);
            return self.local_;
        }

        [[nodiscard]] auto negotiate(this KeyExchange& self, std::string_view ciphers, Bytes packet) -> bool {
            if (packet.size() < 22 || packet.front() != std::to_underlying(Message::kexinit)) return false;
            self.remote_.assign_range(packet);
            Reader reader{Bytes(self.remote_).subspan(17)};
            std::array<std::string_view, 10> fields;
            for (auto& field : fields) {
                auto name = reader.text();
                if (!name) return false;
                field = *name;
            }
            if (reader.s.size() != 5 || common(kex, fields[0]).empty() ||
                common("none", fields[6]).empty() || common("none", fields[7]).empty()) return false;
            self.host_algorithm_ = common(host_keys, fields[1]);
            auto cs = parse_cipher_kind(common(ciphers, fields[2]));
            auto sc = parse_cipher_kind(common(ciphers, fields[3]));
            if (self.host_algorithm_.empty() || !cs || !sc) return false;
            self.tx_.cipher = *cs;
            self.rx_.cipher = *sc;
            self.strict_ = !common(strict_server, fields[0]).empty();
            self.skip_guess_ = reader.s.front() &&
                (fields[0].substr(0, fields[0].find(',')) != kex ||
                 fields[1].substr(0, fields[1].find(',')) != self.host_algorithm_);
            return true;
        }

        [[nodiscard]] auto strict(this KeyExchange const& self) noexcept -> bool { return self.strict_; }
        [[nodiscard]] auto guessed(this KeyExchange& self, Byte type) noexcept -> bool {
            return type >= 30 && type <= 49 && std::exchange(self.skip_guess_, false);
        }

        [[nodiscard]] auto ephemeral(this KeyExchange& self) -> std::optional<Buffer> {
            if (self.services_.host->secure_random(self.private_key_.data(), self.private_key_.size()) ||
                self.services_.x25519_public(self.private_key_.data(), self.public_key_.data())) return {};
            Writer body(37);
            body.message(Message::ecdh_init).string(self.public_key_);
            return std::move(body.buf);
        }

        [[nodiscard]] auto accept(this KeyExchange& self, Bytes body, std::string_view client,
                                  std::string_view server, std::span<Fingerprint const> pins,
                                  Fingerprint& session, bool initial) -> bool {
            Reader reader{body};
            auto key = reader.string(), peer = reader.string(), signature = reader.string();
            if (!key || key->empty() || !peer || peer->size() != 32 || !signature ||
                signature->empty() || !reader.empty()) return false;
            Fingerprint secret;
            Wipe wipe{secret};
            auto const& services = self.services_;
            if (services.x25519(self.private_key_.data(), peer->data(), secret.data())) return false;
            cleanse(self.private_key_);
            Writer transcript(client.size() + server.size() + self.local_.size() + self.remote_.size() +
                              key->size() + 7 * 4 + 2 * 32 + 37);
            transcript.string(client).string(server).string(self.local_).string(self.remote_)
                      .string(*key).string(self.public_key_).string(*peer).mpint(secret);
            Fingerprint hash;
            auto hashed = sha256(services, transcript.buf, hash);
            services.host->crypto->cleanse(transcript.buf.data(), transcript.buf.size());
            if (!hashed || !verify_host_key(services, *key, pins, hash, *signature, self.host_algorithm_)) return false;
            if (initial) session = hash;
            auto direction = [&](DirectionKeys& keys, char iv, char base) {
                if (keys.cipher != CipherKind::chacha20_poly1305 &&
                    !derive(services, secret, hash, session, iv, keys.iv)) return false;
                return derive(services, secret, hash, session, base, std::span(keys.key).first(keys.key_bytes()));
            };
            return direction(self.tx_, 'A', 'C') && direction(self.rx_, 'B', 'D');
        }

        [[nodiscard]] auto install_tx(this KeyExchange& self, PacketCipher& tx, bool reset) -> bool {
            return tx.activate(std::move(self.tx_), reset);
        }
        [[nodiscard]] auto install_rx(this KeyExchange& self, PacketCipher& rx, bool reset) -> bool {
            return rx.activate(std::move(self.rx_), reset);
        }
    };
}
