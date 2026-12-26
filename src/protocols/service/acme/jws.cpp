module;
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/nid.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/stack.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

module acme.jws;
import std;
import crypto;
import encoding.base64;

namespace acme {
    namespace {
        template<class T, auto FreeFn>
        struct SslPtr {
            T* ptr = nullptr;
            explicit SslPtr(T* p = nullptr) noexcept : ptr(p) {}
            SslPtr(SslPtr const&) = delete;
            auto operator=(SslPtr const&) -> SslPtr& = delete;
            SslPtr(SslPtr&& o) noexcept : ptr(std::exchange(o.ptr, nullptr)) {}
            ~SslPtr() { if (ptr) FreeFn(ptr); }
            auto get() const noexcept -> T* { return ptr; }
            explicit operator bool() const noexcept { return ptr != nullptr; }
        };

        auto bio_to_string(BIO* bio) -> std::string {
            BUF_MEM* mem = nullptr;
            BIO_get_mem_ptr(bio, &mem);
            if (!mem || !mem->data || !mem->length) return {};
            return std::string(mem->data, mem->length);
        }

        auto ec_coords(EC_KEY const* ec, KeyType& key_type, std::vector<std::uint8_t>& x, std::vector<std::uint8_t>& y) -> bool {
            auto const* group = EC_KEY_get0_group(ec);
            auto const* pub = EC_KEY_get0_public_key(ec);
            if (!group || !pub) return false;
            int nid = EC_GROUP_get_curve_name(group);
            std::size_t coord_len = 0;
            if (nid == NID_X9_62_prime256v1) { key_type = KeyType::p256; coord_len = 32; }
            else if (nid == NID_secp384r1) { key_type = KeyType::p384; coord_len = 48; }
            else return false;
            x.assign(coord_len, 0);
            y.assign(coord_len, 0);
            SslPtr<BIGNUM, BN_free> bx(BN_new()), by(BN_new());
            if (!bx || !by || !EC_POINT_get_affine_coordinates_GFp(group, pub, bx.get(), by.get(), nullptr)) return false;
            return BN_bn2bin_padded(x.data(), x.size(), bx.get()) && BN_bn2bin_padded(y.data(), y.size(), by.get());
        }

        auto make_ec_evp(KeyType key_type) -> SslPtr<EVP_PKEY, EVP_PKEY_free> {
            int nid = key_type == KeyType::p384 ? NID_secp384r1 : NID_X9_62_prime256v1;
            SslPtr<EC_KEY, EC_KEY_free> ec(EC_KEY_new_by_curve_name(nid));
            if (!ec || !EC_KEY_generate_key(ec.get())) return SslPtr<EVP_PKEY, EVP_PKEY_free>{};
            SslPtr<EVP_PKEY, EVP_PKEY_free> pkey(EVP_PKEY_new());
            if (!pkey || !EVP_PKEY_assign_EC_KEY(pkey.get(), ec.ptr)) return SslPtr<EVP_PKEY, EVP_PKEY_free>{};
            ec.ptr = nullptr;
            return pkey;
        }

        auto make_p256_evp() -> SslPtr<EVP_PKEY, EVP_PKEY_free> { return make_ec_evp(KeyType::p256); }

        auto key_to_pem(EVP_PKEY* pkey) -> std::expected<std::string, std::string> {
            SslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()));
            struct WipeBio {
                BIO* b;
                ~WipeBio() {
                    BUF_MEM* mem = nullptr;
                    if (b && BIO_get_mem_ptr(b, &mem) && mem && mem->data && mem->length)
                        crypto::cleanse({reinterpret_cast<std::uint8_t*>(mem->data), mem->length});
                }
            } wipe{bio.get()};
            if (!bio || !PEM_write_bio_PKCS8PrivateKey(bio.get(), pkey, nullptr, nullptr, 0, nullptr, nullptr))
                return std::unexpected("failed to serialize EC private key");
            return bio_to_string(bio.get());
        }

        auto valid_jws_header_value(std::string_view s) noexcept -> bool {
            return std::ranges::none_of(s, [](unsigned char c) {
                return c <= 0x20 || c >= 0x7f || c == '"' || c == '\\';
            });
        }

        auto valid_san_domain(std::string_view d) noexcept -> bool {
            return !d.empty() && d.size() <= 253 && std::ranges::none_of(d, [](unsigned char c) {
                return c <= 0x20 || c >= 0x7f || c == ',' || c == '"' || c == '\\';
            });
        }

        using Extension = SslPtr<X509_EXTENSION, X509_EXTENSION_free>;

        auto dns_san(std::string_view primary, std::span<std::string const> additional = {}) -> Extension {
            SslPtr<GENERAL_NAMES, GENERAL_NAMES_free> names(GENERAL_NAMES_new());
            auto add_name = [&](std::string_view domain) {
                SslPtr<GENERAL_NAME, GENERAL_NAME_free> name(GENERAL_NAME_new());
                SslPtr<ASN1_IA5STRING, ASN1_IA5STRING_free> dns(ASN1_IA5STRING_new());
                if (!name || !dns || !ASN1_STRING_set(dns.get(), domain.data(), static_cast<int>(domain.size())))
                    return false;
                GENERAL_NAME_set0_value(name.get(), GEN_DNS, std::exchange(dns.ptr, nullptr));
                if (!sk_GENERAL_NAME_push(names.get(), name.get())) return false;
                name.ptr = nullptr;
                return true;
            };
            if (!names || !add_name(primary)) return Extension{};
            for (auto const& domain : additional)
                if (!add_name(domain)) return Extension{};
            return Extension(X509V3_EXT_i2d(NID_subject_alt_name, 0, names.get()));
        }
    }

    auto base64url_encode(std::span<std::uint8_t const> bytes) -> std::string {
        return encoding::encode_base64url(bytes, false);
    }

    auto base64url_decode(std::string_view text) -> std::expected<std::vector<std::uint8_t>, std::string> {
        auto is_ws = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
        while (!text.empty() && is_ws(text.front())) text.remove_prefix(1);
        while (!text.empty() && is_ws(text.back())) text.remove_suffix(1);
        if (text.empty()) return std::unexpected("invalid base64url length");
        auto decoded = encoding::decode_base64url(text, false);
        if (!decoded) return std::unexpected("invalid base64url encoding");
        return std::move(*decoded);
    }

    auto sha256_bytes(std::span<std::uint8_t const> bytes) -> std::expected<std::array<std::uint8_t, 32>, std::string> {
        std::array<std::uint8_t, 32> out{};
        if (!SHA256(bytes.data(), bytes.size(), out.data())) return std::unexpected("SHA256 failed");
        return out;
    }

    auto EcAccountKey::generate(KeyType key_type) -> std::expected<EcAccountKey, std::string> {
        auto pkey = make_ec_evp(key_type);
        if (!pkey) return std::unexpected(key_type == KeyType::p384 ? "P-384 keygen failed" : "P-256 keygen failed");
        auto pem = key_to_pem(pkey.get());
        if (!pem) return std::unexpected(pem.error());
        KeyType detected = key_type;
        std::vector<std::uint8_t> x, y;
        if (!ec_coords(EVP_PKEY_get0_EC_KEY(pkey.get()), detected, x, y)) return std::unexpected("invalid EC coords");
        return EcAccountKey(std::move(*pem), detected, std::move(x), std::move(y));
    }

    auto EcAccountKey::generate_p256() -> std::expected<EcAccountKey, std::string> {
        return generate(KeyType::p256);
    }

    auto EcAccountKey::generate_p384() -> std::expected<EcAccountKey, std::string> {
        return generate(KeyType::p384);
    }

    auto EcAccountKey::from_pem(std::string_view pem) -> std::expected<EcAccountKey, std::string> {
        SslPtr<BIO, BIO_free> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
        if (!bio) return std::unexpected("BIO alloc failed");
        SslPtr<EVP_PKEY, EVP_PKEY_free> pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
        if (!pkey || EVP_PKEY_id(pkey.get()) != EVP_PKEY_EC) return std::unexpected("not an EC private key");
        KeyType kt = KeyType::p256;
        std::vector<std::uint8_t> x, y;
        if (!ec_coords(EVP_PKEY_get0_EC_KEY(pkey.get()), kt, x, y)) return std::unexpected("not a P-256 or P-384 key");
        return EcAccountKey(std::string(pem), kt, std::move(x), std::move(y));
    }

    auto EcAccountKey::jwk_json() const -> std::string {
        std::string_view crv = key_type_ == KeyType::p384 ? "P-384" : "P-256";
        return std::format("{{\"crv\":\"{}\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
                           crv, base64url_encode(x_), base64url_encode(y_));
    }

    auto EcAccountKey::jwk_thumbprint() const -> std::expected<std::string, std::string> {
        auto jwk = jwk_json();
        auto hash = sha256_bytes(std::span(reinterpret_cast<std::uint8_t const*>(jwk.data()), jwk.size()));
        if (!hash) return std::unexpected(hash.error());
        return base64url_encode(*hash);
    }

    auto EcAccountKey::key_authorization(std::string_view token) const -> std::expected<std::string, std::string> {
        auto thumb = jwk_thumbprint();
        if (!thumb) return std::unexpected(thumb.error());
        return std::format("{}.{}", token, *thumb);
    }

    auto EcAccountKey::dns01_txt_value(std::string_view token) const -> std::expected<std::string, std::string> {
        auto digest = tls_alpn01_digest(token);
        if (!digest) return std::unexpected(digest.error());
        return base64url_encode(*digest);
    }

    auto EcAccountKey::tls_alpn01_digest(std::string_view token) const -> std::expected<std::array<std::uint8_t, 32>, std::string> {
        auto ka = key_authorization(token);
        if (!ka) return std::unexpected(ka.error());
        return sha256_bytes(std::span(reinterpret_cast<std::uint8_t const*>(ka->data()), ka->size()));
    }

    auto EcAccountKey::sign_raw(std::span<std::uint8_t const> msg) const -> std::expected<std::vector<std::uint8_t>, std::string> {
        std::array<std::uint8_t, 48> digest_buf{};
        std::size_t const coord_len = key_type_ == KeyType::p384 ? 48u : 32u;
        if (key_type_ == KeyType::p384) {
            if (!SHA384(msg.data(), msg.size(), digest_buf.data())) return std::unexpected("SHA384 failed");
        } else {
            if (!SHA256(msg.data(), msg.size(), digest_buf.data())) return std::unexpected("SHA256 failed");
        }
        SslPtr<BIO, BIO_free> bio(BIO_new_mem_buf(private_pem_.data(), static_cast<int>(private_pem_.size())));
        SslPtr<EVP_PKEY, EVP_PKEY_free> pkey(bio ? PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr) : nullptr);
        EC_KEY* ec = pkey ? EVP_PKEY_get0_EC_KEY(pkey.get()) : nullptr;
        if (!ec) return std::unexpected("failed to reload signing key");
        SslPtr<ECDSA_SIG, ECDSA_SIG_free> sig(ECDSA_do_sign(digest_buf.data(), static_cast<int>(coord_len), ec));
        if (!sig) return std::unexpected("ECDSA_do_sign failed");
        BIGNUM const* r = nullptr;
        BIGNUM const* s = nullptr;
        ECDSA_SIG_get0(sig.get(), &r, &s);
        std::vector<std::uint8_t> raw(coord_len * 2u, 0);
        if (!BN_bn2bin_padded(raw.data(), coord_len, r) || !BN_bn2bin_padded(raw.data() + coord_len, coord_len, s))
            return std::unexpected("ECDSA signature encoding failed");
        return raw;
    }

    auto EcAccountKey::sign_es256_raw(std::span<std::uint8_t const> msg) const -> std::expected<std::array<std::uint8_t, 64>, std::string> {
        if (key_type_ != KeyType::p256) return std::unexpected("sign_es256_raw requires a P-256 key");
        auto raw = sign_raw(msg);
        if (!raw) return std::unexpected(raw.error());
        if (raw->size() != 64) return std::unexpected("unexpected ES256 signature length");
        std::array<std::uint8_t, 64> out{};
        std::ranges::copy(*raw, out.begin());
        return out;
    }

    auto sign_jws(EcAccountKey const& key, std::string_view url, std::string_view nonce,
                  std::string_view payload_json, std::string_view kid) -> std::expected<std::string, std::string> {
        if (url.empty() || nonce.empty() || !valid_jws_header_value(url) || !valid_jws_header_value(nonce) ||
            (!kid.empty() && !valid_jws_header_value(kid)))
            return std::unexpected("invalid JWS protected header field");
        auto const alg = key.jws_alg();
        std::string protected_json = kid.empty()
            ? std::format("{{\"alg\":\"{}\",\"jwk\":{},\"nonce\":\"{}\",\"url\":\"{}\"}}", alg, key.jwk_json(), nonce, url)
            : std::format("{{\"alg\":\"{}\",\"kid\":\"{}\",\"nonce\":\"{}\",\"url\":\"{}\"}}", alg, kid, nonce, url);
        auto prot_b64 = base64url_encode(std::span(reinterpret_cast<std::uint8_t const*>(protected_json.data()), protected_json.size()));
        auto pay_b64 = base64url_encode(std::span(reinterpret_cast<std::uint8_t const*>(payload_json.data()), payload_json.size()));
        auto signing_input = prot_b64 + "." + pay_b64;
        auto sig = key.sign_raw(std::span(reinterpret_cast<std::uint8_t const*>(signing_input.data()), signing_input.size()));
        if (!sig) return std::unexpected(sig.error());
        return std::format("{{\"protected\":\"{}\",\"payload\":\"{}\",\"signature\":\"{}\"}}",
                           prot_b64, pay_b64, base64url_encode(*sig));
    }

    auto sign_eab_jws(EcAccountKey const& account_key, std::string_view new_account_url,
                      std::string_view eab_kid, std::span<std::uint8_t const> eab_hmac_key)
        -> std::expected<std::string, std::string> {
        if (new_account_url.empty() || eab_kid.empty() || eab_hmac_key.empty() ||
            !valid_jws_header_value(new_account_url) || !valid_jws_header_value(eab_kid))
            return std::unexpected("invalid ACME EAB parameters");
        // RFC 8555 §7.3.4: External Account Binding JWS (HS256 over account JWK).
        auto protected_json = std::format("{{\"alg\":\"HS256\",\"kid\":\"{}\",\"url\":\"{}\"}}",
                                          eab_kid, new_account_url);
        auto payload_json = account_key.jwk_json();
        auto prot_b64 = base64url_encode(
            std::span(reinterpret_cast<std::uint8_t const*>(protected_json.data()), protected_json.size()));
        auto pay_b64 = base64url_encode(
            std::span(reinterpret_cast<std::uint8_t const*>(payload_json.data()), payload_json.size()));
        auto signing_input = prot_b64 + "." + pay_b64;
        auto mac = crypto::hmac(crypto::Hash::sha256, eab_hmac_key,
            std::span(reinterpret_cast<std::uint8_t const*>(signing_input.data()), signing_input.size()));
        if (!mac) return std::unexpected("ACME EAB HS256 signing failed");
        return std::format("{{\"protected\":\"{}\",\"payload\":\"{}\",\"signature\":\"{}\"}}",
                           prot_b64, pay_b64, base64url_encode(*mac));
    }

    auto generate_csr(std::span<std::string const> domains, KeyType key_type) -> std::expected<GeneratedCsr, std::string> {
        if (domains.empty()) return std::unexpected("ACME CSR requires at least one domain");
        for (auto const& d : domains)
            if (!valid_san_domain(d)) return std::unexpected("invalid ACME CSR domain");
        auto pkey = make_ec_evp(key_type);
        if (!pkey) return std::unexpected("leaf keygen failed");
        auto pem = key_to_pem(pkey.get());
        if (!pem) return std::unexpected(pem.error());

        SslPtr<X509_REQ, X509_REQ_free> req(X509_REQ_new());
        if (!req || !X509_REQ_set_version(req.get(), 0) || !X509_REQ_set_pubkey(req.get(), pkey.get()))
            return std::unexpected("X509_REQ init failed");
        X509_NAME* name = X509_REQ_get_subject_name(req.get());
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            reinterpret_cast<unsigned char const*>(domains[0].data()), static_cast<int>(domains[0].size()), -1, 0);

        auto ext = dns_san(domains.front(), domains.subspan(1));
        auto sk_free = [](STACK_OF(X509_EXTENSION)* s) { sk_X509_EXTENSION_pop_free(s, X509_EXTENSION_free); };
        std::unique_ptr<STACK_OF(X509_EXTENSION), decltype(sk_free)> exts(sk_X509_EXTENSION_new_null(), sk_free);
        if (!ext || !exts || !sk_X509_EXTENSION_push(exts.get(), ext.ptr))
            return std::unexpected("SAN extension build failed");
        ext.ptr = nullptr;
        EVP_MD const* md = key_type == KeyType::p384 ? EVP_sha384() : EVP_sha256();
        if (!X509_REQ_add_extensions(req.get(), exts.get()) || !X509_REQ_sign(req.get(), pkey.get(), md))
            return std::unexpected("CSR signing failed");

        int len = i2d_X509_REQ(req.get(), nullptr);
        if (len <= 0) return std::unexpected("CSR DER encode failed");
        std::vector<std::uint8_t> der(static_cast<std::size_t>(len));
        unsigned char* p = der.data();
        if (i2d_X509_REQ(req.get(), &p) != len) return std::unexpected("CSR DER write failed");
        return GeneratedCsr{base64url_encode(der), std::move(*pem)};
    }

    auto generate_csr_p384(std::span<std::string const> domains) -> std::expected<GeneratedCsr, std::string> {
        return generate_csr(domains, KeyType::p384);
    }

    auto generate_alpn01_cert(std::string_view domain, std::array<std::uint8_t, 32> const& acme_digest)
        -> std::expected<AlpnValidationCert, std::string> {
        if (!valid_san_domain(domain)) return std::unexpected("invalid ACME ALPN domain");
        auto pkey = make_p256_evp();
        if (!pkey) return std::unexpected("ALPN cert keygen failed");
        auto kpem = key_to_pem(pkey.get());
        if (!kpem) return std::unexpected(kpem.error());

        SslPtr<X509, X509_free> x(X509_new());
        if (!x) return std::unexpected("X509_new failed");
        X509_set_version(x.get(), 2);
        ASN1_INTEGER_set_uint64(X509_get_serialNumber(x.get()), 1);
        X509_gmtime_adj(X509_getm_notBefore(x.get()), 0);
        X509_gmtime_adj(X509_getm_notAfter(x.get()), 7 * 86400);
        X509_set_pubkey(x.get(), pkey.get());
        X509_NAME* sub = X509_get_subject_name(x.get());
        X509_NAME_add_entry_by_txt(sub, "CN", MBSTRING_ASC,
            reinterpret_cast<unsigned char const*>(domain.data()), static_cast<int>(domain.size()), -1, 0);
        X509_set_issuer_name(x.get(), sub);

        auto san_ext = dns_san(domain);
        if (!san_ext || !X509_add_ext(x.get(), san_ext.get(), -1)) return std::unexpected("ALPN SAN add failed");

        // RFC 8737 §3: id-pe-acmeIdentifier (1.3.6.1.5.5.7.1.31), critical, DER OCTET STRING of 32-byte digest.
        std::array<std::uint8_t, 34> der_oct{};
        der_oct[0] = 0x04;
        der_oct[1] = 0x20;
        std::ranges::copy(acme_digest, der_oct.begin() + 2);
        SslPtr<ASN1_OBJECT, ASN1_OBJECT_free> oid(OBJ_txt2obj("1.3.6.1.5.5.7.1.31", 1));
        SslPtr<ASN1_OCTET_STRING, ASN1_OCTET_STRING_free> oct(ASN1_OCTET_STRING_new());
        if (!oid || !oct || !ASN1_OCTET_STRING_set(oct.get(), der_oct.data(), static_cast<int>(der_oct.size())))
            return std::unexpected("ALPN extension value failed");
        SslPtr<X509_EXTENSION, X509_EXTENSION_free> acme_ext(X509_EXTENSION_create_by_OBJ(nullptr, oid.get(), 1, oct.get()));
        if (!acme_ext || !X509_add_ext(x.get(), acme_ext.get(), -1) || !X509_sign(x.get(), pkey.get(), EVP_sha256()))
            return std::unexpected("ALPN cert sign failed");

        SslPtr<BIO, BIO_free> bio(BIO_new(BIO_s_mem()));
        if (!bio || !PEM_write_bio_X509(bio.get(), x.get())) return std::unexpected("ALPN cert PEM write failed");
        return AlpnValidationCert{bio_to_string(bio.get()), std::move(*kpem)};
    }

    auto parse_cert_validity(std::string_view cert_pem) -> std::expected<CertValidity, std::string> {
        SslPtr<BIO, BIO_free> bio(BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size())));
        SslPtr<X509, X509_free> x(bio ? PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr) : nullptr);
        if (!x) return std::unexpected("invalid X509 PEM certificate");
        int64_t nb = 0, na = 0;
        if (!ASN1_TIME_to_posix(X509_get0_notBefore(x.get()), &nb) ||
            !ASN1_TIME_to_posix(X509_get0_notAfter(x.get()), &na))
            return std::unexpected("failed to decode certificate validity");
        if (na <= nb) return std::unexpected("invalid certificate validity window");
        return CertValidity{static_cast<std::int64_t>(nb), static_cast<std::int64_t>(na)};
    }

    auto extract_cert_sans(std::string_view cert_pem) -> std::expected<std::vector<std::string>, std::string> {
        SslPtr<BIO, BIO_free> bio(BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size())));
        SslPtr<X509, X509_free> x(bio ? PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr) : nullptr);
        if (!x) return std::unexpected("invalid X509 PEM certificate");
        std::vector<std::string> out;
        auto append_lower = [&](char const* data, std::size_t len) {
            if (!data || len == 0) return;
            std::string s(data, len);
            for (char& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            if (std::ranges::find(out, s) == out.end()) out.push_back(std::move(s));
        };
        if (auto* names = static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(x.get(), NID_subject_alt_name, nullptr, nullptr))) {
            struct NamesGuard { GENERAL_NAMES* p; ~NamesGuard() { GENERAL_NAMES_free(p); } } guard{names};
            auto const count = sk_GENERAL_NAME_num(names);
            for (std::size_t i = 0; i < count; ++i) {
                auto const* gn = sk_GENERAL_NAME_value(names, i);
                if (!gn || gn->type != GEN_DNS || !gn->d.dNSName) continue;
                auto const* bytes = ASN1_STRING_get0_data(gn->d.dNSName);
                int const len = ASN1_STRING_length(gn->d.dNSName);
                if (bytes && len > 0) append_lower(reinterpret_cast<char const*>(bytes), static_cast<std::size_t>(len));
            }
        }
        if (out.empty()) {
            if (X509_NAME* sub = X509_get_subject_name(x.get())) {
                int idx = X509_NAME_get_index_by_NID(sub, NID_commonName, -1);
                if (idx >= 0) {
                    if (X509_NAME_ENTRY* entry = X509_NAME_get_entry(sub, idx)) {
                        if (ASN1_STRING* str = X509_NAME_ENTRY_get_data(entry)) {
                            auto const* bytes = ASN1_STRING_get0_data(str);
                            int const len = ASN1_STRING_length(str);
                            if (bytes && len > 0) append_lower(reinterpret_cast<char const*>(bytes), static_cast<std::size_t>(len));
                        }
                    }
                }
            }
        }
        return out;
    }

    auto verify_cert_key_pair(std::string_view cert_pem, std::string_view key_pem)
        -> std::expected<CertValidity, std::string> {
        if (cert_pem.empty() || key_pem.empty())
            return std::unexpected("ACME certificate or private key PEM is empty");
        SslPtr<BIO, BIO_free> cbio(BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size())));
        SslPtr<X509, X509_free> x(cbio ? PEM_read_bio_X509(cbio.get(), nullptr, nullptr, nullptr) : nullptr);
        if (!x) return std::unexpected("invalid X509 PEM certificate");
        SslPtr<BIO, BIO_free> kbio(BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size())));
        SslPtr<EVP_PKEY, EVP_PKEY_free> pkey(kbio ? PEM_read_bio_PrivateKey(kbio.get(), nullptr, nullptr, nullptr) : nullptr);
        if (!pkey) return std::unexpected("invalid PEM private key");
        if (X509_check_private_key(x.get(), pkey.get()) != 1)
            return std::unexpected("ACME certificate public key does not match private key");
        int64_t nb = 0, na = 0;
        if (!ASN1_TIME_to_posix(X509_get0_notBefore(x.get()), &nb) ||
            !ASN1_TIME_to_posix(X509_get0_notAfter(x.get()), &na))
            return std::unexpected("failed to decode certificate validity");
        if (na <= nb) return std::unexpected("invalid certificate validity window");
        return CertValidity{static_cast<std::int64_t>(nb), static_cast<std::int64_t>(na)};
    }
}
