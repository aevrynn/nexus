module openvpn.tls_crypt;
import std;
import crypto;

namespace openvpn {
    namespace {
        auto write_be32(std::span<std::uint8_t> out, std::size_t off, std::uint32_t v) noexcept -> void {
            out[off] = static_cast<std::uint8_t>(v >> 24);
            out[off + 1] = static_cast<std::uint8_t>(v >> 16);
            out[off + 2] = static_cast<std::uint8_t>(v >> 8);
            out[off + 3] = static_cast<std::uint8_t>(v);
        }

        auto read_be32(std::span<std::uint8_t const> in, std::size_t off) noexcept -> std::uint32_t {
            return (std::uint32_t(in[off]) << 24) | (std::uint32_t(in[off + 1]) << 16) |
                   (std::uint32_t(in[off + 2]) << 8) | std::uint32_t(in[off + 3]);
        }

        auto increment_be128(std::array<std::uint8_t, 16>& ctr) noexcept -> void {
            for (int i = 15; i >= 0; --i) {
                if (++ctr[static_cast<std::size_t>(i)] != 0) break;
            }
        }
    }

    namespace tls_crypt_detail {
        // Pure BoringSSL libcrypto AES-256-CTR stream transform (NIST SP 800-38A / OpenVPN tls-crypt).
        auto aes256_ctr_xor(std::span<std::uint8_t const, 32> key,
                            std::span<std::uint8_t const, 16> iv,
                            std::span<std::uint8_t const> input,
                            std::span<std::uint8_t> output) noexcept -> bool {
            if (input.size() != output.size()) return false;
            boringssl::AES_KEY aes{};
            if (boringssl::AES_set_encrypt_key(key.data(), 256, &aes) != 0) return false;
            struct KeyCleanse {
                boringssl::AES_KEY& k;
                std::array<std::uint8_t, 16> ctr{};
                std::array<std::uint8_t, 16> ks{};
                ~KeyCleanse() {
                    boringssl::OPENSSL_cleanse(&k, sizeof(k));
                    crypto::cleanse(ctr);
                    crypto::cleanse(ks);
                }
            } state{aes};
            std::ranges::copy(iv, state.ctr.begin());
            std::size_t pos = 0;
            while (pos < input.size()) {
                boringssl::AES_encrypt(state.ctr.data(), state.ks.data(), &aes);
                increment_be128(state.ctr);
                std::size_t chunk = std::min<std::size_t>(16, input.size() - pos);
                for (std::size_t i = 0; i < chunk; ++i)
                    output[pos + i] = static_cast<std::uint8_t>(input[pos + i] ^ state.ks[i]);
                pos += chunk;
            }
            return true;
        }

        auto hmac_compute(bool use_sha1, std::span<std::uint8_t const> key,
                          std::span<std::uint8_t const> part1,
                          std::span<std::uint8_t const> part2) -> std::expected<crypto::Bytes, std::string> {
            static constexpr std::uint8_t kEmpty = 0;
            auto const* md = use_sha1 ? boringssl::EVP_sha1() : boringssl::EVP_sha256();
            boringssl::ScopedHMAC_CTX ctx;
            if (!boringssl::HMAC_Init_ex(ctx.get(), key.empty() ? &kEmpty : key.data(), key.size(), md, nullptr) ||
                (!part1.empty() && !boringssl::HMAC_Update(ctx.get(), part1.data(), part1.size())) ||
                (!part2.empty() && !boringssl::HMAC_Update(ctx.get(), part2.data(), part2.size()))) {
                boringssl::ERR_clear_error();
                return std::unexpected(use_sha1 ? "HMAC-SHA1 computation failed" : "HMAC-SHA256 computation failed");
            }
            crypto::Bytes tag(boringssl::EVP_MD_size(md));
            unsigned int out_len = 0;
            if (!boringssl::HMAC_Final(ctx.get(), tag.data(), &out_len) || out_len != tag.size()) {
                boringssl::ERR_clear_error();
                crypto::cleanse(tag);
                return std::unexpected(use_sha1 ? "HMAC-SHA1 finalize failed" : "HMAC-SHA256 computation failed");
            }
            return tag;
        }
    }

    auto ControlReplayWindow::check_and_record(std::uint32_t packet_id, std::uint32_t timestamp) noexcept -> bool {
        if (packet_id == 0) return false;
        if (!initialized_) {
            initialized_ = true;
            epoch_time_ = timestamp;
            max_time_ = timestamp;
            max_id_ = packet_id;
            bitmap_ = 1;
            return true;
        }
        if (timestamp > max_time_) {
            max_time_ = timestamp;
            if (packet_id > max_id_) {
                auto shift = packet_id - max_id_;
                bitmap_ = (shift >= 64) ? std::uint64_t{1} : ((bitmap_ << shift) | std::uint64_t{1});
            } else {
                epoch_time_ = timestamp;
                bitmap_ = 1;
            }
            max_id_ = packet_id;
            return true;
        }
        if (timestamp < epoch_time_ || (max_time_ - timestamp) > kTimeBacktrackSeconds) return false;
        if (packet_id > max_id_) {
            auto shift = packet_id - max_id_;
            bitmap_ = (shift >= 64) ? std::uint64_t{1} : ((bitmap_ << shift) | std::uint64_t{1});
            max_id_ = packet_id;
            return true;
        }
        auto delta = max_id_ - packet_id;
        if (delta >= 64) return false;
        std::uint64_t bit = std::uint64_t{1} << delta;
        if (bitmap_ & bit) return false;
        bitmap_ |= bit;
        return true;
    }

    TlsAuthCodec::~TlsAuthCodec() {
        crypto::cleanse(tx_key_);
        crypto::cleanse(rx_key_);
        active_ = false;
    }

    TlsAuthCodec::TlsAuthCodec(TlsAuthCodec&& other) noexcept
        : tx_key_(other.tx_key_), rx_key_(other.rx_key_), use_sha1_(other.use_sha1_),
          tx_packet_id_(other.tx_packet_id_), replay_(other.replay_),
          active_(std::exchange(other.active_, false)) {
        crypto::cleanse(other.tx_key_);
        crypto::cleanse(other.rx_key_);
    }

    auto TlsAuthCodec::operator=(TlsAuthCodec&& other) noexcept -> TlsAuthCodec& {
        if (this != &other) {
            crypto::cleanse(tx_key_);
            crypto::cleanse(rx_key_);
            tx_key_ = other.tx_key_;
            rx_key_ = other.rx_key_;
            use_sha1_ = other.use_sha1_;
            tx_packet_id_ = other.tx_packet_id_;
            replay_ = other.replay_;
            active_ = std::exchange(other.active_, false);
            crypto::cleanse(other.tx_key_);
            crypto::cleanse(other.rx_key_);
        }
        return *this;
    }

    auto TlsAuthCodec::init(std::span<std::uint8_t const, 256> static_key,
                            KeyDirection direction, bool server_role, bool use_sha1) noexcept -> bool {
        auto key0_hmac = static_key.subspan<64, 64>();
        auto key1_hmac = static_key.subspan<192, 64>();
        if (direction == KeyDirection::bidirectional) {
            std::ranges::copy(key0_hmac, tx_key_.begin());
            std::ranges::copy(key0_hmac, rx_key_.begin());
        } else {
            bool tx_is_0 = (direction == KeyDirection::client_0) ? !server_role : server_role;
            std::ranges::copy(tx_is_0 ? key0_hmac : key1_hmac, tx_key_.begin());
            std::ranges::copy(tx_is_0 ? key1_hmac : key0_hmac, rx_key_.begin());
        }
        use_sha1_ = use_sha1;
        tx_packet_id_ = 0;
        replay_.reset();
        active_ = true;
        return true;
    }

    auto TlsAuthCodec::wrap(std::span<std::uint8_t const> plain_control,
                            std::uint32_t timestamp) -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (!active_) return std::unexpected("tls-auth codec not initialized");
        if (plain_control.size() < 9) return std::unexpected("control packet too short for tls-auth");
        if (tx_packet_id_ == std::numeric_limits<std::uint32_t>::max())
            return std::unexpected("tls-auth packet id exhausted");
        std::uint32_t pid = ++tx_packet_id_;
        std::array<std::uint8_t, 8> pid_ts{};
        write_be32(pid_ts, 0, pid);
        write_be32(pid_ts, 4, timestamp);

        // OpenVPN tls-auth computes HMAC over [pkt_id:4][timestamp:4][opcode_kid:1][sid:8][rest...].
        auto key_slice = std::span<std::uint8_t const>(tx_key_).first(tag_size());
        auto tag = tls_crypt_detail::hmac_compute(use_sha1_, key_slice, pid_ts, plain_control);
        if (!tag) return std::unexpected(tag.error());

        // Wire order: [opcode_kid:1][sid:8][hmac:tag_size][pkt_id:4][timestamp:4][rest...].
        std::vector<std::uint8_t> out;
        out.reserve(plain_control.size() + tag->size() + 8);
        out.insert(out.end(), plain_control.begin(), plain_control.begin() + 9);
        out.insert(out.end(), tag->begin(), tag->end());
        out.insert(out.end(), pid_ts.begin(), pid_ts.end());
        out.insert(out.end(), plain_control.begin() + 9, plain_control.end());
        return out;
    }

    auto TlsAuthCodec::unwrap(std::span<std::uint8_t const> wire_packet)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (!active_) return std::unexpected("tls-auth codec not initialized");
        auto tlen = tag_size();
        if (wire_packet.size() < 9 + tlen + 8)
            return std::unexpected("tls-auth packet too short");

        auto header9 = wire_packet.first(9);
        auto wire_tag = wire_packet.subspan(9, tlen);
        auto pid_ts = wire_packet.subspan(9 + tlen, 8);
        auto rest = wire_packet.subspan(9 + tlen + 8);

        std::vector<std::uint8_t> plain;
        plain.reserve(9 + rest.size());
        plain.insert(plain.end(), header9.begin(), header9.end());
        plain.insert(plain.end(), rest.begin(), rest.end());

        auto key_slice = std::span<std::uint8_t const>(rx_key_).first(tlen);
        auto expected = tls_crypt_detail::hmac_compute(use_sha1_, key_slice, pid_ts, plain);
        if (!expected) return std::unexpected(expected.error());
        if (!crypto::constant_time_equal(wire_tag, *expected))
            return std::unexpected("tls-auth HMAC verification failed");

        auto pid = read_be32(pid_ts, 0);
        auto ts = read_be32(pid_ts, 4);
        if (!replay_.check_and_record(pid, ts))
            return std::unexpected("tls-auth replay detected");
        return plain;
    }

    TlsCryptCodec::~TlsCryptCodec() {
        crypto::cleanse(tx_cipher_key_);
        crypto::cleanse(tx_hmac_key_);
        crypto::cleanse(rx_cipher_key_);
        crypto::cleanse(rx_hmac_key_);
        active_ = false;
    }

    TlsCryptCodec::TlsCryptCodec(TlsCryptCodec&& other) noexcept
        : tx_cipher_key_(other.tx_cipher_key_), tx_hmac_key_(other.tx_hmac_key_),
          rx_cipher_key_(other.rx_cipher_key_), rx_hmac_key_(other.rx_hmac_key_),
          tx_packet_id_(other.tx_packet_id_), replay_(other.replay_),
          active_(std::exchange(other.active_, false)) {
        crypto::cleanse(other.tx_cipher_key_);
        crypto::cleanse(other.tx_hmac_key_);
        crypto::cleanse(other.rx_cipher_key_);
        crypto::cleanse(other.rx_hmac_key_);
    }

    auto TlsCryptCodec::operator=(TlsCryptCodec&& other) noexcept -> TlsCryptCodec& {
        if (this != &other) {
            crypto::cleanse(tx_cipher_key_);
            crypto::cleanse(tx_hmac_key_);
            crypto::cleanse(rx_cipher_key_);
            crypto::cleanse(rx_hmac_key_);
            tx_cipher_key_ = other.tx_cipher_key_;
            tx_hmac_key_ = other.tx_hmac_key_;
            rx_cipher_key_ = other.rx_cipher_key_;
            rx_hmac_key_ = other.rx_hmac_key_;
            tx_packet_id_ = other.tx_packet_id_;
            replay_ = other.replay_;
            active_ = std::exchange(other.active_, false);
            crypto::cleanse(other.tx_cipher_key_);
            crypto::cleanse(other.tx_hmac_key_);
            crypto::cleanse(other.rx_cipher_key_);
            crypto::cleanse(other.rx_hmac_key_);
        }
        return *this;
    }

    auto TlsCryptCodec::init(std::span<std::uint8_t const, 256> static_key, bool server_role) noexcept -> bool {
        // OpenVPN tls-crypt / tls-crypt-v2 key schedule (tls_crypt_init_key):
        // server uses KEY_DIRECTION_NORMAL  (tx = slot 0 [0..31]/[64..95], rx = slot 1 [128..159]/[192..223]).
        // client uses KEY_DIRECTION_INVERSE (tx = slot 1 [128..159]/[192..223], rx = slot 0 [0..31]/[64..95]).
        auto slot0_cipher = static_key.subspan<0, 32>();
        auto slot0_hmac = static_key.subspan<64, 32>();
        auto slot1_cipher = static_key.subspan<128, 32>();
        auto slot1_hmac = static_key.subspan<192, 32>();
        if (server_role) {
            std::ranges::copy(slot0_cipher, tx_cipher_key_.begin());
            std::ranges::copy(slot0_hmac, tx_hmac_key_.begin());
            std::ranges::copy(slot1_cipher, rx_cipher_key_.begin());
            std::ranges::copy(slot1_hmac, rx_hmac_key_.begin());
        } else {
            std::ranges::copy(slot1_cipher, tx_cipher_key_.begin());
            std::ranges::copy(slot1_hmac, tx_hmac_key_.begin());
            std::ranges::copy(slot0_cipher, rx_cipher_key_.begin());
            std::ranges::copy(slot0_hmac, rx_hmac_key_.begin());
        }
        tx_packet_id_ = 0;
        replay_.reset();
        active_ = true;
        return true;
    }

    auto TlsCryptCodec::wrap(std::span<std::uint8_t const> plain_control,
                             std::uint32_t timestamp) -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (!active_) return std::unexpected("tls-crypt codec not initialized");
        if (plain_control.size() < 9) return std::unexpected("control packet too short for tls-crypt");
        if (tx_packet_id_ == std::numeric_limits<std::uint32_t>::max())
            return std::unexpected("tls-crypt packet id exhausted");

        std::uint32_t pid = ++tx_packet_id_;
        std::array<std::uint8_t, 17> header{};
        std::copy_n(plain_control.begin(), 9, header.begin());
        write_be32(header, 9, pid);
        write_be32(header, 13, timestamp);
        auto body = plain_control.subspan(9);

        // SIV-like MAC-then-CTR: Tag = HMAC-SHA256(hmac_key, header || body), IV = Tag[0..15].
        auto tag = tls_crypt_detail::hmac_compute(false, tx_hmac_key_, header, body);
        if (!tag || tag->size() != 32) return std::unexpected("tls-crypt HMAC failed");

        std::vector<std::uint8_t> out(17 + 32 + body.size());
        std::ranges::copy(header, out.begin());
        std::ranges::copy(*tag, out.begin() + 17);
        auto iv = std::span<std::uint8_t const, 16>(tag->data(), 16);
        auto ct = std::span<std::uint8_t>(out).subspan(17 + 32);
        if (!tls_crypt_detail::aes256_ctr_xor(tx_cipher_key_, iv, body, ct))
            return std::unexpected("tls-crypt AES-256-CTR encrypt failed");
        return out;
    }

    auto TlsCryptCodec::unwrap(std::span<std::uint8_t const> wire_packet)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (!active_) return std::unexpected("tls-crypt codec not initialized");
        if (wire_packet.size() < 17 + 32) return std::unexpected("tls-crypt packet too short");

        auto header = wire_packet.first(17);
        auto wire_tag = wire_packet.subspan(17, 32);
        auto ct = wire_packet.subspan(17 + 32);

        std::vector<std::uint8_t> body(ct.size());
        auto iv = std::span<std::uint8_t const, 16>(wire_tag.data(), 16);
        if (!tls_crypt_detail::aes256_ctr_xor(rx_cipher_key_, iv, ct, body)) {
            crypto::cleanse(body);
            return std::unexpected("tls-crypt AES-256-CTR decrypt failed");
        }
        auto expected = tls_crypt_detail::hmac_compute(false, rx_hmac_key_, header, body);
        if (!expected || !crypto::constant_time_equal(wire_tag, *expected)) {
            crypto::cleanse(body);
            return std::unexpected("tls-crypt authentication failed");
        }
        auto pid = read_be32(header, 9);
        auto ts = read_be32(header, 13);
        if (!replay_.check_and_record(pid, ts)) {
            crypto::cleanse(body);
            return std::unexpected("tls-crypt replay detected");
        }
        std::vector<std::uint8_t> plain;
        plain.reserve(9 + body.size());
        plain.insert(plain.end(), header.begin(), header.begin() + 9);
        plain.insert(plain.end(), body.begin(), body.end());
        crypto::cleanse(body);
        return plain;
    }
}
