module ssh.crypto;
import std;
import crypto;
import ssh.wire;
import ssh.bcrypt_pbkdf;
import boringssl;

namespace ssh {
    namespace b = ::boringssl;
    namespace {
        auto decode_pem_body(std::string_view pem, std::string_view label) -> std::optional<std::vector<std::uint8_t>> {
            auto begin_marker = std::string("-----BEGIN ") + std::string(label) + "-----";
            auto end_marker = std::string("-----END ") + std::string(label) + "-----";
            auto pos = pem.find(begin_marker);
            if (pos == std::string_view::npos) return {};
            auto body_start = pos + begin_marker.size();
            auto end_pos = pem.find(end_marker, body_start);
            if (end_pos == std::string_view::npos) return {};
            return decode_base64(pem.substr(body_start, end_pos - body_start));
        }

        auto extract_p256_ec_key(std::span<std::uint8_t const> priv, std::span<std::uint8_t const> pub_oct,
                                 std::unique_ptr<b::EC_KEY, decltype(&b::EC_KEY_free)>& out) -> bool {
            out.reset(b::EC_KEY_new_by_curve_name(b::nid_x9_62_prime256v1));
            if (!out) return false;
            std::unique_ptr<b::BIGNUM, decltype(&b::BN_clear_free)> d(
                b::BN_bin2bn(priv.data(), priv.size(), nullptr), b::BN_clear_free);
            if (!d || b::EC_KEY_set_private_key(out.get(), d.get()) != 1) return false;
            auto const* grp = b::EC_KEY_get0_group(out.get());
            std::unique_ptr<b::EC_POINT, decltype(&b::EC_POINT_free)> pt(b::EC_POINT_new(grp), b::EC_POINT_free);
            if (!pt || b::EC_POINT_oct2point(grp, pt.get(), pub_oct.data(), pub_oct.size(), nullptr) != 1) return false;
            return b::EC_KEY_set_public_key(out.get(), pt.get()) == 1;
        }

        auto parse_ecdsa_p256_pub_blob(std::span<std::uint8_t const> blob,
                                       std::unique_ptr<b::EC_KEY, decltype(&b::EC_KEY_free)>& out) -> bool {
            Reader r{blob};
            auto alg = r.text(), curve = r.text();
            auto oct = r.string();
            if (!alg || !curve || !oct || !r.empty() || *alg != "ecdsa-sha2-nistp256" || *curve != "nistp256" || oct->size() != 65)
                return false;
            out.reset(b::EC_KEY_new_by_curve_name(b::nid_x9_62_prime256v1));
            if (!out) return false;
            auto const* grp = b::EC_KEY_get0_group(out.get());
            std::unique_ptr<b::EC_POINT, decltype(&b::EC_POINT_free)> pt(b::EC_POINT_new(grp), b::EC_POINT_free);
            if (!pt || b::EC_POINT_oct2point(grp, pt.get(), oct->data(), oct->size(), nullptr) != 1) return false;
            return b::EC_KEY_set_public_key(out.get(), pt.get()) == 1;
        }

        auto bn_bytes(b::BIGNUM const* v) -> std::vector<std::uint8_t> {
            std::vector<std::uint8_t> out(b::BN_num_bytes(v));
            if (!out.empty()) b::BN_bn2bin(v, out.data());
            return out;
        }

        auto aes_ctr_decrypt(std::span<std::uint8_t const> key, std::span<std::uint8_t const> iv,
                             std::span<std::uint8_t const> in, std::vector<std::uint8_t>& out) -> bool {
            if (iv.size() != 16 || (key.size() != 16 && key.size() != 24 && key.size() != 32)) return false;
            b::AES_KEY aes{};
            if (b::AES_set_encrypt_key(key.data(), static_cast<unsigned>(key.size() * 8u), &aes) != 0) return false;
            std::array<std::uint8_t, 16> ctr{}, stream{};
            std::ranges::copy(iv, ctr.begin());
            out.resize(in.size());
            for (std::size_t off = 0; off < in.size(); off += 16) {
                b::AES_encrypt(ctr.data(), stream.data(), &aes);
                auto const n = std::min<std::size_t>(16, in.size() - off);
                for (std::size_t i = 0; i < n; ++i) out[off + i] = static_cast<std::uint8_t>(in[off + i] ^ stream[i]);
                for (int i = 15; i >= 0; --i) if (++ctr[static_cast<std::size_t>(i)] != 0) break;
            }
            crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(&aes), sizeof(aes)));
            crypto::cleanse(stream);
            return true;
        }

        auto serialize_rsa_private(b::RSA const* rsa, PrivateKey& out) -> std::expected<void, std::string> {
            unsigned const bits = b::RSA_bits(rsa);
            if (bits < 2048 || bits > 8192) return std::unexpected("SSH RSA key must be 2048..8192 bits");
            b::BIGNUM const* n = nullptr;
            b::BIGNUM const* e = nullptr;
            b::BIGNUM const* d = nullptr;
            b::RSA_get0_key(rsa, &n, &e, &d);
            if (!n || !e || !d) return std::unexpected("incomplete RSA private key");
            std::uint8_t* der = nullptr;
            int len = b::i2d_RSAPrivateKey(rsa, &der);
            if (len <= 0 || !der) return std::unexpected("failed encoding RSA private key");
            out.kind = KeyKind::rsa;
            out.secret_raw.assign(der, der + len);
            crypto::cleanse(std::span<std::uint8_t>(der, static_cast<std::size_t>(len)));
            b::OPENSSL_free(der);
            Writer pw;
            pw.string("ssh-rsa").mpint(bn_bytes(e)).mpint(bn_bytes(n));
            out.pub_blob = std::move(pw.buf);
            return {};
        }

        auto parse_openssh_rsa_block(Reader& pr, PrivateKey& out) -> std::expected<void, std::string> {
            auto n_b = pr.mpint(), e_b = pr.mpint(), d_b = pr.mpint();
            auto iqmp_b = pr.mpint(), p_b = pr.mpint(), q_b = pr.mpint();
            auto comment = pr.text();
            if (!n_b || !e_b || !d_b || !iqmp_b || !p_b || !q_b || !comment)
                return std::unexpected("malformed OpenSSH RSA private key");
            auto make_bn = [](std::span<std::uint8_t const> b) {
                return std::unique_ptr<b::BIGNUM, decltype(&b::BN_clear_free)>(
                    b::BN_bin2bn(b.data(), b.size(), nullptr), b::BN_clear_free);
            };
            auto n = make_bn(*n_b), e = make_bn(*e_b), d = make_bn(*d_b);
            auto p = make_bn(*p_b), q = make_bn(*q_b), iqmp = make_bn(*iqmp_b);
            std::unique_ptr<b::BN_CTX, decltype(&b::BN_CTX_free)> ctx(b::BN_CTX_new(), b::BN_CTX_free);
            if (!n || !e || !d || !p || !q || !iqmp || !ctx)
                return std::unexpected("invalid OpenSSH RSA key components");
            auto pm1 = std::unique_ptr<b::BIGNUM, decltype(&b::BN_clear_free)>(b::BN_dup(p.get()), b::BN_clear_free);
            auto qm1 = std::unique_ptr<b::BIGNUM, decltype(&b::BN_clear_free)>(b::BN_dup(q.get()), b::BN_clear_free);
            auto dmp1 = std::unique_ptr<b::BIGNUM, decltype(&b::BN_clear_free)>(b::BN_new(), b::BN_clear_free);
            auto dmq1 = std::unique_ptr<b::BIGNUM, decltype(&b::BN_clear_free)>(b::BN_new(), b::BN_clear_free);
            if (!pm1 || !qm1 || !dmp1 || !dmq1 ||
                b::BN_sub_word(pm1.get(), 1) != 1 || b::BN_sub_word(qm1.get(), 1) != 1 ||
                b::BN_nnmod(dmp1.get(), d.get(), pm1.get(), ctx.get()) != 1 ||
                b::BN_nnmod(dmq1.get(), d.get(), qm1.get(), ctx.get()) != 1)
                return std::unexpected("failed deriving RSA CRT exponents");
            std::unique_ptr<b::RSA, decltype(&b::RSA_free)> rsa(b::RSA_new(), b::RSA_free);
            if (!rsa || b::RSA_set0_key(rsa.get(), n.get(), e.get(), d.get()) != 1)
                return std::unexpected("invalid OpenSSH RSA modulus/exponents");
            (void)n.release(); (void)e.release(); (void)d.release();
            if (b::RSA_set0_factors(rsa.get(), p.get(), q.get()) != 1)
                return std::unexpected("invalid OpenSSH RSA prime factors");
            (void)p.release(); (void)q.release();
            if (b::RSA_set0_crt_params(rsa.get(), dmp1.get(), dmq1.get(), iqmp.get()) != 1)
                return std::unexpected("invalid OpenSSH RSA CRT parameters");
            (void)dmp1.release(); (void)dmq1.release(); (void)iqmp.release();
            if (b::RSA_check_key(rsa.get()) != 1) return std::unexpected("OpenSSH RSA key failed validation");
            return serialize_rsa_private(rsa.get(), out);
        }

        auto valid_openssh_padding(Reader& pr) noexcept -> bool {
            auto pad = pr.s;
            if (pad.size() > 16) return false;
            for (std::size_t i = 0; i < pad.size(); ++i)
                if (pad[i] != static_cast<std::uint8_t>(i + 1)) return false;
            return true;
        }

        auto pem_passphrase_cb(char* buf, int size, int /*rwflag*/, void* userdata) noexcept -> int {
            if (!buf || size <= 0 || !userdata) return 0;
            auto const* pass = static_cast<std::string_view const*>(userdata);
            if (pass->empty()) return 0;
            auto const n = std::min<std::size_t>(pass->size(), static_cast<std::size_t>(size));
            std::memcpy(buf, pass->data(), n);
            return static_cast<int>(n);
        }

        auto verify_rsa_host_sig(std::span<std::uint8_t const> host_key_blob,
                                 std::span<std::uint8_t const> exchange_hash,
                                 std::span<std::uint8_t const> sig_data,
                                 std::string_view salg) -> std::expected<void, std::string> {
            Reader kr{host_key_blob};
            auto kalg = kr.text();
            auto e_b = kr.mpint(), n_b = kr.mpint();
            if (!kalg || !e_b || !n_b || !kr.empty() || *kalg != "ssh-rsa")
                return std::unexpected("malformed RSA host key");
            std::unique_ptr<b::BIGNUM, decltype(&b::BN_clear_free)> e(
                b::BN_bin2bn(e_b->data(), e_b->size(), nullptr), b::BN_clear_free);
            std::unique_ptr<b::BIGNUM, decltype(&b::BN_clear_free)> n(
                b::BN_bin2bn(n_b->data(), n_b->size(), nullptr), b::BN_clear_free);
            std::unique_ptr<b::RSA, decltype(&b::RSA_free)> rsa(b::RSA_new(), b::RSA_free);
            if (!e || !n || !rsa || b::RSA_set0_key(rsa.get(), n.get(), e.get(), nullptr) != 1)
                return std::unexpected("invalid RSA host key parameters");
            (void)n.release(); (void)e.release();
            unsigned const bits = b::RSA_bits(rsa.get());
            if (bits < 2048 || bits > 8192) return std::unexpected("RSA host key size must be 2048..8192 bits");
            std::unique_ptr<b::EVP_PKEY, decltype(&b::EVP_PKEY_free)> pkey(b::EVP_PKEY_new(), b::EVP_PKEY_free);
            if (!pkey || b::EVP_PKEY_assign_RSA(pkey.get(), rsa.get()) != 1)
                return std::unexpected("failed creating RSA EVP_PKEY");
            (void)rsa.release();
            b::EVP_MD const* md = salg == "rsa-sha2-512" ? b::EVP_sha512()
                                : salg == "rsa-sha2-256" ? b::EVP_sha256()
                                                         : nullptr;
            if (!md) return std::unexpected("unsupported SSH RSA host signature algorithm");
            b::ScopedEVP_MD_CTX mdctx;
            b::EVP_PKEY_CTX* pctx = nullptr;
            if (b::EVP_DigestVerifyInit(mdctx.get(), &pctx, md, nullptr, pkey.get()) != 1 ||
                b::EVP_PKEY_CTX_set_rsa_padding(pctx, b::rsa_pkcs1_padding) != 1 ||
                b::EVP_DigestVerify(mdctx.get(), sig_data.data(), sig_data.size(),
                                    exchange_hash.data(), exchange_hash.size()) != 1)
                return std::unexpected("SSH RSA host signature verification failed");
            return {};
        }
    }

    PrivateKey::~PrivateKey() { crypto::cleanse(secret_raw); }

    auto PrivateKey::operator=(PrivateKey&& other) noexcept -> PrivateKey& {
        if (this != &other) {
            crypto::cleanse(secret_raw);
            kind = other.kind;
            pub_blob = std::move(other.pub_blob);
            secret_raw = std::move(other.secret_raw);
        }
        return *this;
    }

    auto PrivateKey::parse(std::string_view pem, std::string_view passphrase) -> std::expected<PrivateKey, std::string> {
        if (auto der = decode_pem_body(pem, "OPENSSH PRIVATE KEY")) {
            struct Wipe { std::vector<std::uint8_t>& d; ~Wipe() { crypto::cleanse(d); } } wipe{*der};
            static constexpr std::string_view kMagic{"openssh-key-v1\0", 15};
            Reader r{*der};
            auto magic = r.bytes(kMagic.size());
            if (!magic || !std::ranges::equal(*magic,
                    std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(kMagic.data()), kMagic.size())))
                return std::unexpected("invalid OpenSSH private key header");
            auto cipher = r.text(), kdf = r.text();
            auto kdf_opts = r.string();
            auto nkeys = r.u32();
            auto pub = r.string(), priv = r.string();
            if (!cipher || !kdf || !kdf_opts || !nkeys || *nkeys != 1 || !pub || !priv)
                return std::unexpected("malformed OpenSSH private key");
            std::vector<std::uint8_t> decrypted;
            Wipe wipe_dec{decrypted};
            std::span<std::uint8_t const> priv_plain = *priv;
            if (*cipher != "none" || *kdf != "none") {
                if (*kdf != "bcrypt") return std::unexpected("unsupported OpenSSH key KDF: " + std::string(*kdf));
                if (passphrase.empty()) return std::unexpected("encrypted OpenSSH private key requires passphrase");
                std::size_t key_len = 0, iv_len = 16;
                if (*cipher == "aes256-ctr") key_len = 32;
                else if (*cipher == "aes192-ctr") key_len = 24;
                else if (*cipher == "aes128-ctr") key_len = 16;
                else return std::unexpected("unsupported OpenSSH key cipher: " + std::string(*cipher));
                if (priv->empty() || (priv->size() % 16u) != 0)
                    return std::unexpected("corrupt encrypted OpenSSH private key length");
                Reader kr{*kdf_opts};
                auto salt = kr.string();
                auto rounds = kr.u32();
                if (!salt || !rounds || !kr.empty() || salt->empty() || *rounds == 0)
                    return std::unexpected("malformed OpenSSH bcrypt KDF options");
                std::vector<std::uint8_t> key_iv(key_len + iv_len);
                Wipe wipe_kiv{key_iv};
                auto pass_bytes = std::span<std::uint8_t const>(
                    reinterpret_cast<std::uint8_t const*>(passphrase.data()), passphrase.size());
                if (!bcrypt_pbkdf(pass_bytes, *salt, *rounds, key_iv))
                    return std::unexpected("OpenSSH bcrypt KDF failed");
                if (!aes_ctr_decrypt(std::span(key_iv).first(key_len), std::span(key_iv).subspan(key_len, iv_len),
                                     *priv, decrypted))
                    return std::unexpected("OpenSSH private key decryption failed");
                priv_plain = decrypted;
            }
            Reader pr{priv_plain};
            auto c1 = pr.u32(), c2 = pr.u32();
            auto ktype = pr.text();
            if (!c1 || !c2 || *c1 != *c2 || !ktype)
                return std::unexpected(*cipher != "none" ? "incorrect OpenSSH private key passphrase" : "corrupt OpenSSH private key block");
            PrivateKey out;
            if (*ktype == "ssh-ed25519") {
                auto pk = pr.string(), sk = pr.string();
                auto comment = pr.text();
                if (!pk || !sk || !comment || !valid_openssh_padding(pr) || pk->size() != 32 || sk->size() != 64 ||
                    !std::ranges::equal(*pk, sk->subspan(32, 32)))
                    return std::unexpected("invalid OpenSSH Ed25519 private key");
                out.kind = KeyKind::ed25519;
                Writer pw; pw.string("ssh-ed25519").string(*pk);
                out.pub_blob = std::move(pw.buf);
                out.secret_raw.assign(sk->begin(), sk->end());
                return out;
            }
            if (*ktype == "ecdsa-sha2-nistp256") {
                auto curve = pr.text();
                auto q = pr.string(), d = pr.mpint();
                auto comment = pr.text();
                if (!curve || !q || !d || !comment || !valid_openssh_padding(pr) || *curve != "nistp256" || q->size() != 65 || d->empty() || d->size() > 32)
                    return std::unexpected("invalid OpenSSH ECDSA P-256 private key");
                out.kind = KeyKind::ecdsa_p256;
                Writer pw; pw.string("ecdsa-sha2-nistp256").string("nistp256").string(*q);
                out.pub_blob = std::move(pw.buf);
                out.secret_raw.assign(d->begin(), d->end());
                return out;
            }
            if (*ktype == "ssh-rsa") {
                if (auto ok = parse_openssh_rsa_block(pr, out); !ok) return std::unexpected(ok.error());
                if (!valid_openssh_padding(pr)) return std::unexpected("invalid OpenSSH RSA padding");
                return out;
            }
            return std::unexpected("unsupported OpenSSH private key type: " + std::string(*ktype));
        }
        std::unique_ptr<b::BIO, decltype(&b::BIO_free)> bio(
            b::BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), b::BIO_free);
        if (!bio) return std::unexpected("out of memory reading PEM");
        std::unique_ptr<b::EVP_PKEY, decltype(&b::EVP_PKEY_free)> pkey(
            b::PEM_read_bio_PrivateKey(bio.get(), nullptr, &pem_passphrase_cb, const_cast<std::string_view*>(&passphrase)),
            b::EVP_PKEY_free);
        if (!pkey) return std::unexpected("unsupported or encrypted PEM private key");
        int type = b::EVP_PKEY_id(pkey.get());
        PrivateKey out;
        if (type == b::evp_pkey_ed25519) {
            std::array<std::uint8_t, 32> seed{}, pub{};
            std::size_t slen = 32;
            if (b::EVP_PKEY_get_raw_private_key(pkey.get(), seed.data(), &slen) != 1 || slen != 32) {
                crypto::cleanse(seed);
                return std::unexpected("failed reading Ed25519 raw seed");
            }
            out.kind = KeyKind::ed25519;
            out.secret_raw.resize(64);
            b::ED25519_keypair_from_seed(pub.data(), out.secret_raw.data(), seed.data());
            crypto::cleanse(seed);
            Writer pw; pw.string("ssh-ed25519").string(pub);
            out.pub_blob = std::move(pw.buf);
            return out;
        }
        if (type == b::evp_pkey_ec) {
            auto const* ec = b::EVP_PKEY_get0_EC_KEY(pkey.get());
            if (!ec || b::EC_GROUP_get_curve_name(b::EC_KEY_get0_group(ec)) != b::nid_x9_62_prime256v1)
                return std::unexpected("only P-256 ECDSA keys are supported");
            std::array<std::uint8_t, 65> oct{};
            auto len = b::EC_POINT_point2oct(b::EC_KEY_get0_group(ec), b::EC_KEY_get0_public_key(ec),
                b::point_conversion_uncompressed, oct.data(), oct.size(), nullptr);
            if (len != 65) return std::unexpected("failed encoding P-256 public key");
            b::BIGNUM const* d = b::EC_KEY_get0_private_key(ec);
            if (!d) return std::unexpected("missing ECDSA private scalar");
            out.kind = KeyKind::ecdsa_p256;
            out.secret_raw = bn_bytes(d);
            Writer pw; pw.string("ecdsa-sha2-nistp256").string("nistp256").string(oct);
            out.pub_blob = std::move(pw.buf);
            return out;
        }
        if (type == b::evp_pkey_rsa) {
            auto const* rsa = b::EVP_PKEY_get0_RSA(pkey.get());
            if (!rsa) return std::unexpected("missing RSA key data");
            if (auto ok = serialize_rsa_private(rsa, out); !ok) return std::unexpected(ok.error());
            return out;
        }
        return std::unexpected("unsupported PEM key algorithm");
    }

    auto PrivateKey::sign(std::span<std::uint8_t const> msg) const -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (kind == KeyKind::ed25519) {
            if (secret_raw.size() != 64) return std::unexpected("invalid Ed25519 key state");
            std::array<std::uint8_t, 64> sig{};
            if (b::ED25519_sign(sig.data(), msg.data(), msg.size(), secret_raw.data()) != 1)
                return std::unexpected("Ed25519 signing failed");
            Writer w; w.string("ssh-ed25519").string(sig);
            return std::move(w.buf);
        }
        if (kind == KeyKind::rsa) {
            auto const* p = secret_raw.data();
            std::unique_ptr<b::RSA, decltype(&b::RSA_free)> rsa(
                b::d2i_RSAPrivateKey(nullptr, &p, static_cast<long>(secret_raw.size())), b::RSA_free);
            if (!rsa) return std::unexpected("invalid RSA key state");
            std::unique_ptr<b::EVP_PKEY, decltype(&b::EVP_PKEY_free)> pkey(b::EVP_PKEY_new(), b::EVP_PKEY_free);
            if (!pkey || b::EVP_PKEY_assign_RSA(pkey.get(), rsa.get()) != 1)
                return std::unexpected("failed initializing RSA EVP_PKEY");
            (void)rsa.release();
            b::ScopedEVP_MD_CTX mdctx;
            b::EVP_PKEY_CTX* pctx = nullptr;
            std::size_t sig_len = static_cast<std::size_t>(b::EVP_PKEY_size(pkey.get()));
            std::vector<std::uint8_t> sig(sig_len);
            if (b::EVP_DigestSignInit(mdctx.get(), &pctx, b::EVP_sha256(), nullptr, pkey.get()) != 1 ||
                b::EVP_PKEY_CTX_set_rsa_padding(pctx, b::rsa_pkcs1_padding) != 1 ||
                b::EVP_DigestSign(mdctx.get(), sig.data(), &sig_len, msg.data(), msg.size()) != 1)
                return std::unexpected("RSA signing failed");
            sig.resize(sig_len);
            Writer w; w.string("rsa-sha2-256").string(sig);
            return std::move(w.buf);
        }
        Reader pr{pub_blob};
        (void)pr.text(); (void)pr.text();
        auto q = pr.string();
        std::unique_ptr<b::EC_KEY, decltype(&b::EC_KEY_free)> ec(nullptr, b::EC_KEY_free);
        if (!q || !extract_p256_ec_key(secret_raw, *q, ec)) return std::unexpected("invalid ECDSA key state");
        auto digest = crypto::digest(crypto::Hash::sha256, msg);
        if (!digest) return std::unexpected("SHA-256 digest failed");
        std::unique_ptr<b::ECDSA_SIG, decltype(&b::ECDSA_SIG_free)> sig(
            b::ECDSA_do_sign(digest->data(), digest->size(), ec.get()), b::ECDSA_SIG_free);
        if (!sig) return std::unexpected("ECDSA signing failed");
        b::BIGNUM const* r = nullptr;
        b::BIGNUM const* s = nullptr;
        b::ECDSA_SIG_get0(sig.get(), &r, &s);
        Writer inner; inner.mpint(bn_bytes(r)).mpint(bn_bytes(s));
        Writer outer; outer.string("ecdsa-sha2-nistp256").string(inner.buf);
        return std::move(outer.buf);
    }

    auto verify_host_key(std::span<std::uint8_t const> host_key_blob,
                         std::span<std::array<std::uint8_t, 32> const> allowed_pins,
                         std::span<std::uint8_t const> exchange_hash,
                         std::span<std::uint8_t const> sig_blob,
                         std::string_view expected_alg) -> std::expected<void, std::string> {
        if (allowed_pins.empty()) return std::unexpected("SSH host-key-sha256 pin list is empty");
        auto fp = crypto::digest(crypto::Hash::sha256, host_key_blob);
        if (!fp || fp->size() != 32) return std::unexpected("SHA-256 host key hash failed");
        bool pinned = false;
        for (auto const& pin : allowed_pins)
            if (crypto::constant_time_equal(*fp, pin)) { pinned = true; break; }
        if (!pinned) return std::unexpected("SSH server host key does not match any host-key-sha256 pin");
        Reader sr{sig_blob};
        auto salg = sr.text();
        auto sdata = sr.string();
        if (!salg || !sdata || !sr.empty()) return std::unexpected("malformed SSH signature blob");
        if (!expected_alg.empty() && *salg != expected_alg)
            return std::unexpected("SSH host key signature algorithm does not match negotiated algorithm");
        if (*salg == "ssh-ed25519") {
            Reader kr{host_key_blob};
            auto kalg = kr.text();
            auto pk = kr.string();
            if (!kalg || !pk || !kr.empty() || *kalg != "ssh-ed25519" || pk->size() != 32 || sdata->size() != 64)
                return std::unexpected("malformed Ed25519 host key or signature");
            if (b::ED25519_verify(exchange_hash.data(), exchange_hash.size(), sdata->data(), pk->data()) != 1)
                return std::unexpected("SSH Ed25519 host signature verification failed");
            return {};
        }
        if (*salg == "ecdsa-sha2-nistp256") {
            std::unique_ptr<b::EC_KEY, decltype(&b::EC_KEY_free)> ec(nullptr, b::EC_KEY_free);
            if (!parse_ecdsa_p256_pub_blob(host_key_blob, ec))
                return std::unexpected("malformed ECDSA P-256 host key");
            Reader ir{*sdata};
            auto r_b = ir.mpint(), s_b = ir.mpint();
            if (!r_b || !s_b || !ir.empty()) return std::unexpected("malformed ECDSA P-256 signature");
            std::unique_ptr<b::ECDSA_SIG, decltype(&b::ECDSA_SIG_free)> sig(b::ECDSA_SIG_new(), b::ECDSA_SIG_free);
            std::unique_ptr<b::BIGNUM, decltype(&b::BN_clear_free)> r_bn(b::BN_bin2bn(r_b->data(), r_b->size(), nullptr), b::BN_clear_free);
            std::unique_ptr<b::BIGNUM, decltype(&b::BN_clear_free)> s_bn(b::BN_bin2bn(s_b->data(), s_b->size(), nullptr), b::BN_clear_free);
            if (!sig || !r_bn || !s_bn || b::ECDSA_SIG_set0(sig.get(), r_bn.get(), s_bn.get()) != 1)
                return std::unexpected("invalid ECDSA signature components");
            (void)r_bn.release(); (void)s_bn.release();
            auto digest = crypto::digest(crypto::Hash::sha256, exchange_hash);
            if (!digest || b::ECDSA_do_verify(digest->data(), digest->size(), sig.get(), ec.get()) != 1)
                return std::unexpected("SSH ECDSA host signature verification failed");
            return {};
        }
        if (*salg == "rsa-sha2-512" || *salg == "rsa-sha2-256")
            return verify_rsa_host_sig(host_key_blob, exchange_hash, *sdata, *salg);
        return std::unexpected("unsupported SSH host key algorithm: " + std::string(*salg));
    }

    auto random_client_version() -> std::string {
        std::array<std::uint8_t, 2> r{};
        if (!crypto::random_bytes(r)) return "SSH-2.0-OpenSSH_9.6";
        unsigned const major = (r[0] & 1u) ? 9u : 8u;
        unsigned const minor = major == 9u ? (r[1] % 10u) : (r[1] % 10u);
        return "SSH-2.0-OpenSSH_" + std::to_string(major) + "." + std::to_string(minor);
    }
}
