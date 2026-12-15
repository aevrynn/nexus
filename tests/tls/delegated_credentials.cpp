#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509.h>
#include "mtls_test_pki.hpp"

import std;
import crypto;
import tls.certificate_verify;
import tls.client_auth;
import tls.client_keys;
import tls.transcript;

namespace t = tls;
namespace c = ::crypto;
using mtls_test::KeyKind;
using mtls_test::SslPtr;
using mtls_test::TestCert;

namespace {
    using Bytes = std::vector<std::uint8_t>;
    using View = std::span<std::uint8_t const>;

    auto put_u16(Bytes& out, std::uint16_t v) -> void {
        out.push_back(static_cast<std::uint8_t>(v >> 8));
        out.push_back(static_cast<std::uint8_t>(v & 0xff));
    }

    auto put_u24(Bytes& out, std::uint32_t v) -> void {
        out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xff));
        out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
        out.push_back(static_cast<std::uint8_t>(v & 0xff));
    }

    auto put_u32(Bytes& out, std::uint32_t v) -> void {
        out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xff));
        out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xff));
        out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xff));
        out.push_back(static_cast<std::uint8_t>(v & 0xff));
    }

    auto spki_der(EVP_PKEY* pkey) -> Bytes {
        int const len = i2d_PUBKEY(pkey, nullptr);
        if (len <= 0) std::abort();
        Bytes out(static_cast<std::size_t>(len));
        unsigned char* p = out.data();
        if (i2d_PUBKEY(pkey, &p) != len) std::abort();
        return out;
    }

    auto sign_with_key(EVP_PKEY* pkey, std::uint16_t scheme, View msg) -> Bytes {
        SslPtr<EVP_MD_CTX, EVP_MD_CTX_free> ctx(EVP_MD_CTX_new());
        EVP_MD const* md = nullptr;
        if (scheme == 0x0403) md = EVP_sha256();
        else if (scheme == 0x0503) md = EVP_sha384();
        else if (scheme == 0x0807) md = nullptr;
        else std::abort();
        if (!ctx || EVP_DigestSignInit(ctx.get(), nullptr, md, nullptr, pkey) != 1) std::abort();
        std::size_t sig_len = 0;
        if (EVP_DigestSign(ctx.get(), nullptr, &sig_len, msg.data(), msg.size()) != 1) std::abort();
        Bytes sig(sig_len);
        if (EVP_DigestSign(ctx.get(), sig.data(), &sig_len, msg.data(), msg.size()) != 1) std::abort();
        sig.resize(sig_len);
        return sig;
    }

    auto make_dc_leaf(std::string_view cn, TestCert const& ca, bool include_oid, bool critical_oid,
        std::string_view oid_payload = {}) -> TestCert {
        auto pkey = mtls_test::generate_key(KeyKind::ecdsa_p256);
        SslPtr<X509, X509_free> x(X509_new());
        X509_set_version(x.get(), 2);
        ASN1_INTEGER_set(X509_get_serialNumber(x.get()), mtls_test::next_serial());
        X509_gmtime_adj(X509_getm_notBefore(x.get()), -3600);
        X509_gmtime_adj(X509_getm_notAfter(x.get()), 86400 * 30);
        X509_set_pubkey(x.get(), pkey.get());
        auto* sub = X509_get_subject_name(x.get());
        X509_NAME_add_entry_by_txt(sub, "CN", MBSTRING_ASC,
            reinterpret_cast<unsigned char const*>(cn.data()), static_cast<int>(cn.size()), -1, 0);
        X509_set_issuer_name(x.get(), X509_get_subject_name(ca.x509.get()));
        mtls_test::add_ext(x.get(), ca.x509.get(), NID_basic_constraints, "critical,CA:FALSE");
        mtls_test::add_ext(x.get(), ca.x509.get(), NID_key_usage, "critical,digitalSignature");
        mtls_test::add_ext(x.get(), ca.x509.get(), NID_ext_key_usage, "serverAuth");
        mtls_test::add_ext(x.get(), ca.x509.get(), NID_subject_alt_name, "DNS:dc.example");
        if (include_oid) {
            SslPtr<ASN1_OBJECT, ASN1_OBJECT_free> oid(OBJ_txt2obj("1.3.6.1.4.1.44363.44", 1));
            SslPtr<ASN1_OCTET_STRING, ASN1_OCTET_STRING_free> oct(ASN1_OCTET_STRING_new());
            ASN1_OCTET_STRING_set(oct.get(),
                reinterpret_cast<unsigned char const*>(oid_payload.data()),
                static_cast<int>(oid_payload.size()));
            SslPtr<X509_EXTENSION, X509_EXTENSION_free> ext(
                X509_EXTENSION_create_by_OBJ(nullptr, oid.get(), critical_oid ? 1 : 0, oct.get()));
            if (!ext || X509_add_ext(x.get(), ext.get(), -1) != 1) std::abort();
        }
        if (!mtls_test::sign_x509(x.get(), ca.pkey.get())) std::abort();
        return mtls_test::finalize_cert(std::move(x), std::move(pkey));
    }

    auto build_dc_extension_body(TestCert const& leaf, EVP_PKEY* dc_key, std::uint32_t valid_time,
        std::uint16_t expected_verify_alg, std::uint16_t cert_sig_alg) -> Bytes {
        auto spki = spki_der(dc_key);
        Bytes cred;
        put_u32(cred, valid_time);
        put_u16(cred, expected_verify_alg);
        put_u24(cred, static_cast<std::uint32_t>(spki.size()));
        cred.insert(cred.end(), spki.begin(), spki.end());

        static constexpr char kLabel[] = "TLS, server delegated credentials";
        Bytes to_sign(64, 0x20);
        to_sign.insert(to_sign.end(), kLabel, kLabel + sizeof(kLabel)); // includes NUL
        to_sign.insert(to_sign.end(), leaf.cert_der.begin(), leaf.cert_der.end());
        to_sign.insert(to_sign.end(), cred.begin(), cred.end());
        put_u16(to_sign, cert_sig_alg);

        auto sig = sign_with_key(leaf.pkey.get(), cert_sig_alg, to_sign);
        Bytes dc = cred;
        put_u16(dc, cert_sig_alg);
        put_u16(dc, static_cast<std::uint16_t>(sig.size()));
        dc.insert(dc.end(), sig.begin(), sig.end());
        return dc;
    }

    auto build_cert_message(View leaf_der, View leaf_dc_ext, View ca_der = {}, View ca_dc_ext = {}) -> Bytes {
        Bytes entries;
        auto push_entry = [&](View cert_der, View dc_ext) {
            put_u24(entries, static_cast<std::uint32_t>(cert_der.size()));
            entries.insert(entries.end(), cert_der.begin(), cert_der.end());
            Bytes exts;
            if (!dc_ext.empty()) {
                put_u16(exts, 34);
                put_u16(exts, static_cast<std::uint16_t>(dc_ext.size()));
                exts.insert(exts.end(), dc_ext.begin(), dc_ext.end());
            }
            put_u16(entries, static_cast<std::uint16_t>(exts.size()));
            entries.insert(entries.end(), exts.begin(), exts.end());
        };
        push_entry(leaf_der, leaf_dc_ext);
        if (!ca_der.empty()) push_entry(ca_der, ca_dc_ext);
        Bytes body;
        body.push_back(0); // empty context
        put_u24(body, static_cast<std::uint32_t>(entries.size()));
        body.insert(body.end(), entries.begin(), entries.end());
        Bytes msg{11};
        put_u24(msg, static_cast<std::uint32_t>(body.size()));
        msg.insert(msg.end(), body.begin(), body.end());
        return msg;
    }

    auto build_cert_verify(EVP_PKEY* signing_key, std::uint16_t scheme, View transcript_hash) -> Bytes {
        static constexpr char kServerCtx[] = "TLS 1.3, server CertificateVerify";
        Bytes msg(64, 0x20);
        msg.insert(msg.end(), kServerCtx, kServerCtx + sizeof(kServerCtx));
        msg.insert(msg.end(), transcript_hash.begin(), transcript_hash.end());
        auto sig = sign_with_key(signing_key, scheme, msg);
        Bytes out{15};
        put_u24(out, static_cast<std::uint32_t>(4 + sig.size()));
        put_u16(out, scheme);
        put_u16(out, static_cast<std::uint16_t>(sig.size()));
        out.insert(out.end(), sig.begin(), sig.end());
        return out;
    }

    auto base_transcript() -> t::Transcript {
        auto tr = t::Transcript::create(c::Hash::sha256);
        Bytes ch{1, 0, 0, 0}, sh{2, 0, 0, 0}, ee{8, 0, 0, 2, 0, 0};
        if (!tr || !tr->append(ch) || !tr->append(sh) || !tr->append(ee)) std::abort();
        return std::move(*tr);
    }

    auto dns_bytes(std::string_view s) -> View {
        return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()};
    }
}

int main() {
    auto ca = mtls_test::make_ca("DC Test CA", KeyKind::ecdsa_p256);
    auto leaf = make_dc_leaf("dc.example", ca, true, false);
    auto leaf_no_oid = make_dc_leaf("dc.example", ca, false, false);
    auto leaf_crit_oid = make_dc_leaf("dc.example", ca, true, true);
    auto leaf_nonempty_oid = make_dc_leaf("dc.example", ca, true, false, "x");
    auto dc_key = mtls_test::generate_key(KeyKind::ed25519);

    std::array<View, 1> anchors{ca.cert_der};
    std::array<std::uint16_t, 2> offered_sig{0x0403, 0x0807};
    std::array<std::uint16_t, 2> dc_offered{0x0807, 0x0403};
    auto const now = leaf.valid_time;

    auto valid_dc = build_dc_extension_body(leaf, dc_key.get(), 86400 * 3, 0x0807, 0x0403);

    // 1. Direct verification succeeds
    auto direct = t::verify_server_delegated_credential(leaf.cert_der, valid_dc, dc_offered, offered_sig, now);
    if (!direct || direct->expected_cert_verify_algorithm != 0x0807 || direct->spki_der.empty()) return 1;

    // 2. Full ClientAuth handshake using DC Ed25519 key for CertificateVerify
    {
        auto cert_msg = build_cert_message(leaf.cert_der, valid_dc);
        auto tr = base_transcript();
        if (!tr.append(cert_msg)) return 2;
        auto h1 = tr.snapshot();
        auto cv = build_cert_verify(dc_key.get(), 0x0807, *h1);
        if (!tr.append(cv)) return 3;
        auto h2 = tr.snapshot();
        auto fin_data = t::finished_verify_data(c::Hash::sha256, Bytes(32, 0x22), *h2);
        if (!fin_data) return 4;
        Bytes fin{20, 0, 0, 32};
        fin.insert(fin.end(), fin_data->view().begin(), fin_data->view().end());

        t::ClientAuth auth(c::Hash::sha256, base_transcript(), t::Secret(Bytes(32, 0x11)), t::Secret(Bytes(32, 0x22)),
            false, false, std::vector<std::uint16_t>(dc_offered.begin(), dc_offered.end()));
        if (!auth.certificate(cert_msg, anchors, t::PeerNameKind::dns, dns_bytes("dc.example"), now)) return 5;
        if (!auth.certificate_verify(cv, offered_sig)) return 6;
        if (!auth.server_finished(fin)) return 7;
        if (!auth.client_finished()) return 8;
    }

    // 3. Reject CertificateVerify signed by leaf key when DC was presented
    {
        auto cert_msg = build_cert_message(leaf.cert_der, valid_dc);
        auto tr = base_transcript();
        if (!tr.append(cert_msg)) return 9;
        auto cv_wrong_key = build_cert_verify(leaf.pkey.get(), 0x0403, *tr.snapshot());
        t::ClientAuth auth(c::Hash::sha256, base_transcript(), t::Secret(Bytes(32, 0x11)), t::Secret(Bytes(32, 0x22)),
            false, false, std::vector<std::uint16_t>(dc_offered.begin(), dc_offered.end()));
        if (!auth.certificate(cert_msg, anchors, t::PeerNameKind::dns, dns_bytes("dc.example"), now)) return 10;
        if (auth.certificate_verify(cv_wrong_key, offered_sig)) return 11;
    }

    // 4. Reject missing / critical / non-empty delegationUsage OID
    auto dc_no_oid = build_dc_extension_body(leaf_no_oid, dc_key.get(), 86400, 0x0807, 0x0403);
    if (t::verify_server_delegated_credential(leaf_no_oid.cert_der, dc_no_oid, dc_offered, offered_sig, now)) return 12;

    auto dc_crit_oid = build_dc_extension_body(leaf_crit_oid, dc_key.get(), 86400, 0x0807, 0x0403);
    if (t::verify_server_delegated_credential(leaf_crit_oid.cert_der, dc_crit_oid, dc_offered, offered_sig, now)) return 13;

    auto dc_nonempty_oid = build_dc_extension_body(leaf_nonempty_oid, dc_key.get(), 86400, 0x0807, 0x0403);
    if (t::verify_server_delegated_credential(leaf_nonempty_oid.cert_der, dc_nonempty_oid, dc_offered, offered_sig, now)) return 14;

    // 5. Reject remaining TTL > 7 days, expired time, and time before notBefore
    // Note: make_dc_leaf sets notBefore = now - 3600, so 8 days exceeds 7d remaining TTL.
    auto dc_too_long = build_dc_extension_body(leaf, dc_key.get(), 8 * 86400, 0x0807, 0x0403);
    if (t::verify_server_delegated_credential(leaf.cert_der, dc_too_long, dc_offered, offered_sig, now)) return 15;
    if (t::verify_server_delegated_credential(leaf.cert_der, valid_dc, dc_offered, offered_sig, now + 86400 * 4)) return 16;
    if (t::verify_server_delegated_credential(leaf.cert_der, valid_dc, dc_offered, offered_sig, now - 7200)) return 17;

    // 6. Reject DC algorithm not offered by client (and cert sig alg not offered)
    std::array<std::uint16_t, 1> only_p256{0x0403};
    std::array<std::uint16_t, 1> only_ed25519{0x0807};
    if (t::verify_server_delegated_credential(leaf.cert_der, valid_dc, only_p256, offered_sig, now)) return 18;
    if (t::verify_server_delegated_credential(leaf.cert_der, valid_dc, dc_offered, only_ed25519, now)) return 22;

    // 7. Reject tampered DC signature
    auto tampered = valid_dc;
    tampered.back() ^= 0x01;
    if (t::verify_server_delegated_credential(leaf.cert_der, tampered, dc_offered, offered_sig, now)) return 19;

    // 8. Reject unoffered DC extension in ClientAuth::certificate
    {
        auto cert_msg = build_cert_message(leaf.cert_der, valid_dc);
        t::ClientAuth auth(c::Hash::sha256, base_transcript(), t::Secret(Bytes(32, 0x11)), t::Secret(Bytes(32, 0x22)));
        if (auth.certificate(cert_msg, anchors, t::PeerNameKind::dns, dns_bytes("dc.example"), now)) return 20;
    }

    // 9. Reject DC extension placed on non-leaf certificate entry
    {
        auto cert_msg = build_cert_message(leaf.cert_der, {}, ca.cert_der, valid_dc);
        t::ClientAuth auth(c::Hash::sha256, base_transcript(), t::Secret(Bytes(32, 0x11)), t::Secret(Bytes(32, 0x22)),
            false, false, std::vector<std::uint16_t>(dc_offered.begin(), dc_offered.end()));
        if (auth.certificate(cert_msg, anchors, t::PeerNameKind::dns, dns_bytes("dc.example"), now)) return 21;
    }

    std::cout << "RFC 9345 Delegated Credentials verification tests passed\n";
    return 0;
}
