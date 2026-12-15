module ssh.crypto;
import std;
import crypto;
import encoding.endian;
import ssh.wire;
import boringssl;

namespace ssh {
    namespace b = ::boringssl;
    namespace {
        using encoding::read_be32;
        using encoding::write_be32;
        auto chacha_nonce(std::uint32_t seqno) noexcept -> std::array<std::uint8_t, 12> {
            std::array<std::uint8_t, 12> n{};
            write_be32(std::span<std::uint8_t, 4>(n.data() + 8, 4), seqno);
            return n;
        }
        auto first_csv_item(std::string_view csv) noexcept -> std::string_view {
            auto comma = csv.find(',');
            return comma == std::string_view::npos ? csv : csv.substr(0, comma);
        }
    }

    auto compute_exchange_hash(std::string_view v_c, std::string_view v_s,
                               std::span<std::uint8_t const> i_c, std::span<std::uint8_t const> i_s,
                               std::span<std::uint8_t const> host_key_blob,
                               std::span<std::uint8_t const> q_c, std::span<std::uint8_t const> q_s,
                               std::span<std::uint8_t const> shared_k)
        -> std::expected<std::array<std::uint8_t, 32>, std::string> {
        Writer w;
        w.string(v_c).string(v_s).string(i_c).string(i_s)
            .string(host_key_blob).string(q_c).string(q_s).mpint(shared_k);
        auto d = crypto::digest(crypto::Hash::sha256, w.buf);
        crypto::cleanse(w.buf);
        if (!d || d->size() != 32) return std::unexpected("exchange hash failed");
        std::array<std::uint8_t, 32> out{};
        std::ranges::copy(*d, out.begin());
        return out;
    }

    auto derive_key(std::span<std::uint8_t const> shared_k, std::span<std::uint8_t const> exchange_hash,
                    char letter, std::span<std::uint8_t const> session_id, std::size_t out_len)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (!out_len) return std::vector<std::uint8_t>{};
        Writer prefix;
        prefix.mpint(shared_k).raw(exchange_hash);
        auto k_enc_sz = prefix.buf.size();
        prefix.byte(static_cast<std::uint8_t>(letter)).raw(session_id);
        auto d1 = crypto::digest(crypto::Hash::sha256, prefix.buf);
        crypto::cleanse(prefix.buf);
        if (!d1) return std::unexpected("SSH KDF failed");
        std::vector<std::uint8_t> out = std::move(*d1);
        Writer next;
        next.mpint(shared_k).raw(exchange_hash);
        (void)k_enc_sz;
        while (out.size() < out_len) {
            next.raw(out);
            auto dn = crypto::digest(crypto::Hash::sha256, next.buf);
            crypto::cleanse(std::span(next.buf).subspan(k_enc_sz));
            next.buf.resize(k_enc_sz);
            if (!dn) { crypto::cleanse(next.buf); crypto::cleanse(out); return std::unexpected("SSH KDF expand failed"); }
            out.insert(out.end(), dn->begin(), dn->end());
            crypto::cleanse(*dn);
        }
        crypto::cleanse(next.buf);
        out.resize(out_len);
        return out;
    }

    SessionKeys::~SessionKeys() {
        crypto::cleanse(iv_cs); crypto::cleanse(iv_sc); crypto::cleanse(k_cs); crypto::cleanse(k_sc);
    }

    auto build_client_kexinit(std::string_view ciphers, bool include_strict_kex) -> std::optional<std::vector<std::uint8_t>> {
        KexInit ci;
        if (!crypto::random_bytes(ci.cookie)) return std::nullopt;
        ci.kex_algorithms = include_strict_kex
            ? ("curve25519-sha256," + std::string(kStrictClientKex))
            : std::string("curve25519-sha256");
        ci.server_host_key_algorithms = "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256";
        ci.enc_c2s = ci.enc_s2c = std::string(ciphers);
        ci.mac_c2s = ci.mac_s2c = "hmac-sha2-256,hmac-sha2-512";
        return encode_kexinit(ci);
    }

    auto negotiate_client_kex(std::string_view ciphers, std::span<std::uint8_t const> server_kexinit)
        -> std::optional<KexNegotiation> {
        auto si = decode_kexinit(server_kexinit);
        if (!si) return std::nullopt;
        constexpr std::string_view kHostKeys = "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256";
        auto kex = negotiate_algorithm("curve25519-sha256", si->kex_algorithms);
        auto hk = negotiate_algorithm(kHostKeys, si->server_host_key_algorithms);
        auto enc_cs = negotiate_algorithm(ciphers, si->enc_c2s);
        auto enc_sc = negotiate_algorithm(ciphers, si->enc_s2c);
        auto c_cs = enc_cs ? parse_cipher_kind(*enc_cs) : std::nullopt;
        auto c_sc = enc_sc ? parse_cipher_kind(*enc_sc) : std::nullopt;
        if (!kex || !hk || !c_cs || !c_sc) return std::nullopt;
        bool skip_guess = si->first_kex_packet_follows &&
            (first_csv_item(si->kex_algorithms) != *kex || first_csv_item(si->server_host_key_algorithms) != *hk);
        return KexNegotiation{*c_cs, *c_sc, list_contains(si->kex_algorithms, kStrictServerKex), skip_guess, std::string(*hk)};
    }

    auto finish_ecdh_kex(std::string_view v_c, std::string_view v_s,
                         std::span<std::uint8_t const> i_c, std::span<std::uint8_t const> i_s,
                         std::span<std::uint8_t const> q_c, crypto::X25519Private const& eph,
                         std::span<std::uint8_t const> reply_payload,
                         std::span<std::array<std::uint8_t, 32> const> allowed_pins,
                         std::span<std::uint8_t const> existing_session_id,
                         CipherKind c_cs, CipherKind c_sc,
                         std::string_view expected_host_key_alg) -> std::optional<SessionKeys> {
        if (reply_payload.empty() || reply_payload[0] != kMsgKexEcdhReply) return std::nullopt;
        Reader rr{reply_payload.subspan(1)};
        auto ks = rr.string(), qs = rr.string(), sig = rr.string();
        if (!ks || !qs || !sig || !rr.empty() || qs->size() != 32) return std::nullopt;
        auto shared = eph.agree(*qs);
        if (!shared) return std::nullopt;
        auto h = compute_exchange_hash(v_c, v_s, i_c, i_s, *ks, q_c, *qs, shared->view());
        if (!h || !verify_host_key(*ks, allowed_pins, *h, *sig, expected_host_key_alg)) return std::nullopt;
        std::span<std::uint8_t const> sid = existing_session_id.empty()
            ? std::span<std::uint8_t const>(*h) : existing_session_id;
        auto iv_cs = derive_key(shared->view(), *h, 'A', sid, cipher_iv_bytes(c_cs));
        auto iv_sc = derive_key(shared->view(), *h, 'B', sid, cipher_iv_bytes(c_sc));
        auto k_cs = derive_key(shared->view(), *h, 'C', sid, cipher_key_bytes(c_cs));
        auto k_sc = derive_key(shared->view(), *h, 'D', sid, cipher_key_bytes(c_sc));
        SessionKeys out;
        out.c_cs = c_cs; out.c_sc = c_sc; out.exchange_hash = *h;
        if (iv_cs) out.iv_cs = std::move(*iv_cs);
        if (iv_sc) out.iv_sc = std::move(*iv_sc);
        if (k_cs) out.k_cs = std::move(*k_cs);
        if (k_sc) out.k_sc = std::move(*k_sc);
        if (!iv_cs || !iv_sc || !k_cs || !k_sc) return std::nullopt;
        return out;
    }

    PacketCipher::~PacketCipher() { crypto::cleanse(key_); crypto::cleanse(iv_); }

    auto PacketCipher::increment_iv() noexcept -> void {
        for (int i = 11; i >= 4; --i)
            if (++iv_[i] != 0) break;
    }

    auto PacketCipher::activate(CipherKind kind, std::span<std::uint8_t const> key, std::span<std::uint8_t const> iv) -> bool {
        if (key.size() != cipher_key_bytes(kind) || iv.size() != cipher_iv_bytes(kind)) return false;
        if (kind == CipherKind::aes128_gcm || kind == CipherKind::aes256_gcm) {
            auto ctx = std::make_unique<crypto::AeadContext>();
            auto algo = kind == CipherKind::aes128_gcm ? crypto::Aead::aes_128_gcm : crypto::Aead::aes_256_gcm;
            if (!ctx->reset(algo, key)) return false;
            aead_ = std::move(ctx);
        } else {
            aead_.reset();
        }
        kind_ = kind;
        packets_ = 0;
        crypto::cleanse(key_); crypto::cleanse(iv_);
        std::ranges::copy(key, key_.begin());
        std::ranges::copy(iv, iv_.begin());
        return true;
    }

    auto PacketCipher::encrypt(std::uint32_t seqno, std::span<std::uint8_t const> payload)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (kind_ != CipherKind::none && packets_ >= (1u << 30))
            return std::unexpected("SSH packet ceiling reached; rekey required");
        std::size_t block = (kind_ == CipherKind::aes128_gcm || kind_ == CipherKind::aes256_gcm) ? 16u : 8u;
        if (payload.size() > kMaxPacketBytes) return std::unexpected("SSH outbound packet too large");
        std::size_t unpadded = (kind_ == CipherKind::none ? 4u : 0u) + 1u + payload.size();
        std::size_t rem = unpadded % block;
        std::size_t pad_len = rem == 0 ? block : (block - rem);
        if (pad_len < 4) pad_len += block;
        std::size_t raw_pkt_len = 1u + payload.size() + pad_len;
        if (raw_pkt_len > kMaxPacketBytes) return std::unexpected("SSH outbound packet too large");
        std::uint32_t pkt_len = static_cast<std::uint32_t>(raw_pkt_len);

        std::vector<std::uint8_t> plain(4u + pkt_len);
        write_be32(std::span<std::uint8_t, 4>(plain.data(), 4), pkt_len);
        plain[4] = static_cast<std::uint8_t>(pad_len);
        std::ranges::copy(payload, plain.begin() + 5);
        std::array<std::uint8_t, 20> pad_rnd{};
        auto pad_view = std::span(pad_rnd).first(pad_len);
        if (!crypto::random_bytes(pad_view)) {
            crypto::cleanse(pad_view);
            crypto::cleanse(plain);
            return std::unexpected("RNG failed");
        }
        std::ranges::copy(pad_view, plain.begin() + 5 + payload.size());
        crypto::cleanse(pad_view);

        if (kind_ == CipherKind::none) return plain;

        if (kind_ == CipherKind::aes128_gcm || kind_ == CipherKind::aes256_gcm) {
            if (!aead_ || !aead_->valid()) { crypto::cleanse(plain); return std::unexpected("SSH AES-GCM uninitialized"); }
            std::vector<std::uint8_t> out(4u + pkt_len + 16u);
            write_be32(std::span<std::uint8_t, 4>(out.data(), 4), pkt_len);
            auto written = aead_->seal_to(std::span(out).subspan(4), iv_,
                std::span(plain).subspan(4), std::span(plain).first(4));
            crypto::cleanse(plain);
            if (!written) return std::unexpected("SSH AES-GCM encrypt failed");
            increment_iv();
            ++packets_;
            out.resize(4u + *written);
            return out;
        }

        auto nonce = chacha_nonce(seqno);
        std::array<std::uint8_t, 32> otk_zeros{}, otk{};
        b::CRYPTO_chacha_20(otk.data(), otk_zeros.data(), otk.size(), key_.data(), nonce.data(), 0);
        std::vector<std::uint8_t> out(plain.size() + 16u);
        b::CRYPTO_chacha_20(out.data(), plain.data(), 4, key_.data() + 32, nonce.data(), 0);
        b::CRYPTO_chacha_20(out.data() + 4, plain.data() + 4, pkt_len, key_.data(), nonce.data(), 1);
        crypto::cleanse(plain);
        std::array<std::uint8_t, 16> tag{};
        crypto::poly1305_to(tag, otk, std::span(out).first(4u + pkt_len));
        crypto::cleanse(otk);
        std::ranges::copy(tag, out.begin() + 4u + pkt_len);
        ++packets_;
        return out;
    }

    auto PacketCipher::decrypt_length(std::uint32_t seqno, std::span<std::uint8_t const, 4> raw_hdr) const
        -> std::expected<std::uint32_t, std::string> {
        std::uint32_t len = 0;
        if (kind_ == CipherKind::chacha20_poly1305) {
            auto nonce = chacha_nonce(seqno);
            std::array<std::uint8_t, 4> plain{};
            b::CRYPTO_chacha_20(plain.data(), raw_hdr.data(), 4, key_.data() + 32, nonce.data(), 0);
            len = read_be32(plain);
        } else {
            len = read_be32(raw_hdr);
        }
        if (len < 8 || len > kMaxPacketBytes) return std::unexpected("invalid SSH packet length");
        return len;
    }

    auto PacketCipher::decrypt_body(std::uint32_t seqno, std::span<std::uint8_t const, 4> raw_hdr,
                                    std::span<std::uint8_t const> rest)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (kind_ != CipherKind::none && packets_ >= (1u << 30))
            return std::unexpected("SSH receive packet ceiling reached; rekey required");
        auto tag_sz = tag_bytes();
        if (rest.size() <= tag_sz) return std::unexpected("truncated SSH packet body");
        auto cipher_body_sz = rest.size() - tag_sz;
        std::vector<std::uint8_t> plain(cipher_body_sz);
        if (kind_ == CipherKind::none) {
            std::ranges::copy(rest, plain.begin());
        } else if (kind_ == CipherKind::aes128_gcm || kind_ == CipherKind::aes256_gcm) {
            if (!aead_ || !aead_->valid()) return std::unexpected("SSH AES-GCM uninitialized");
            auto opened = aead_->open_to(plain, iv_, rest, raw_hdr);
            if (!opened) return std::unexpected("SSH AES-GCM authentication failed");
            increment_iv();
            plain.resize(*opened);
        } else {
            auto nonce = chacha_nonce(seqno);
            std::array<std::uint8_t, 32> otk_zeros{}, otk{};
            b::CRYPTO_chacha_20(otk.data(), otk_zeros.data(), otk.size(), key_.data(), nonce.data(), 0);
            std::array<std::uint8_t, 16> expected_tag{};
            b::poly1305_state poly{};
            b::CRYPTO_poly1305_init(&poly, otk.data());
            b::CRYPTO_poly1305_update(&poly, raw_hdr.data(), raw_hdr.size());
            if (cipher_body_sz > 0) b::CRYPTO_poly1305_update(&poly, rest.data(), cipher_body_sz);
            b::CRYPTO_poly1305_finish(&poly, expected_tag.data());
            crypto::cleanse(otk);
            if (!crypto::constant_time_equal(expected_tag, rest.subspan(cipher_body_sz, 16)))
                return std::unexpected("SSH ChaCha20-Poly1305 authentication failed");
            b::CRYPTO_chacha_20(plain.data(), rest.data(), cipher_body_sz, key_.data(), nonce.data(), 1);
        }
        if (kind_ != CipherKind::none) ++packets_;
        std::uint8_t pad_len = plain[0];
        if (pad_len < 4 || std::size_t(1u + pad_len) > plain.size()) {
            crypto::cleanse(plain);
            return std::unexpected("invalid SSH packet padding");
        }
        plain.resize(plain.size() - pad_len);
        plain.erase(plain.begin());
        return plain;
    }
}
