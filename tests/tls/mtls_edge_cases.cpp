#include "mtls_test_pki.hpp"
#include "mtls_security_tests.hpp"

import std;
import capy;
import corosio;
import crypto;
import memory.budget;
import tls.certificate_verify;
import tls.client_credential;
import tls.client_handshake;
import tls.client_handshake_io;
import tls.client_keys;
import tls.corosio_server_handshake;
import tls.fingerprint;
import tls.handshake;
import tls.hello;
import tls.hello_config;
import tls.mtls;
import tls.profiles;
import tls.record;
import tls.server_flight;
import tls.server_handshake_io;
import tls.server_keys;
import tls.tls12_client;
import tls.tls12_peer_auth;
import tls.tls12_schedule;
import tls.transcript;

namespace t = tls;
namespace c = ::crypto;
using mtls_test::KeyKind;
using mtls_test::TestCert;

namespace {
    auto put16(c::Bytes& out, std::size_t v) -> void {
        out.push_back(static_cast<std::uint8_t>(v >> 8));
        out.push_back(static_cast<std::uint8_t>(v));
    }
    auto put24(c::Bytes& out, std::size_t v) -> void {
        out.push_back(static_cast<std::uint8_t>(v >> 16));
        out.push_back(static_cast<std::uint8_t>(v >> 8));
        out.push_back(static_cast<std::uint8_t>(v));
    }
    auto plain_record(std::uint8_t type, std::span<std::uint8_t const> body) -> c::Bytes {
        c::Bytes out{type, 3, 3, static_cast<std::uint8_t>(body.size() >> 8), static_cast<std::uint8_t>(body.size())};
        out.insert(out.end(), body.begin(), body.end());
        return out;
    }

    struct RawServerEnv {
        c::Bytes ch_wire, sh_wire;
        t::ServerHandshakeKeys skeys;
        t::ClientHandshakeKeys ckeys;
        t::ServerCredential scred;
        std::optional<c::X25519Private> client_key_for_hs;
    };

    auto setup_tls13_raw(TestCert const& server_leaf) -> std::optional<RawServerEnv> {
        auto scred = t::ServerCredential::create_file_contents(
            {reinterpret_cast<std::uint8_t const*>(server_leaf.cert_pem.data()), server_leaf.cert_pem.size()},
            {reinterpret_cast<std::uint8_t const*>(server_leaf.key_pem.data()), server_leaf.key_pem.size()});
        auto xkey = c::X25519Private::generate();
        if (!scred || !xkey) return std::nullopt;
        auto pub = xkey->public_key();
        std::array<std::uint16_t, 1> groups{0x001d};
        auto hello = t::make_client_hello("server.example", {}, groups);
        if (!hello || !pub) return std::nullopt;
        for (auto& ext : hello->extensions) {
            if (ext.type == 51) {
                auto ks = t::KeyShare::encode_client(std::array{t::KeyShareEntry{29, {pub->begin(), pub->end()}}});
                ext.data = std::move(*ks);
            }
        }
        auto ch_body = hello->encode();
        auto ch_wire = t::HandshakeDecoder::encode(1, *ch_body);
        auto skeys = t::server_handshake_keys(*ch_wire, scred->signature_schemes());
        if (!skeys) return std::nullopt;
        auto sh_wire = skeys->server_hello;
        auto ckeys = t::client_handshake_keys(*ch_wire, sh_wire, std::move(*xkey));
        if (!ckeys) return std::nullopt;
        return RawServerEnv{std::move(*ch_wire), std::move(sh_wire), std::move(*skeys), std::move(*ckeys), std::move(*scred), std::nullopt};
    }

    auto test_server_mtls_rejections_and_fragmentation(TestCert const& server_leaf, TestCert const& client_ca,
        TestCert const& client_p256) -> bool {
        auto cc = t::ClientCredential::create_pem(client_p256.cert_pem, client_p256.key_pem);
        if (!cc) return false;

        auto make_auth = [&] {
            t::ServerClientAuthConfig auth;
            auth.mode = t::ClientCertMode::require;
            auth.client_ca_anchors = t::make_shared_trust_anchors(std::vector<c::Bytes>{client_ca.cert_der});
            auth.verification_time = client_p256.valid_time;
            return auth;
        };

        auto run_server_case = [&](int mode) -> bool {
            auto env = setup_tls13_raw(server_leaf);
            if (!env) return false;
            auto auth = make_auth();
            auto sflight = t::ServerFlight::create_with_client_auth(std::move(env->skeys), env->scred, {}, {}, &auth);
            if (!sflight) return false;
            auto dec = t::HandshakeDecoder::create(1048584);
            for (auto const& rec : sflight->records()) {
                auto plain = env->ckeys.read.open(rec);
                auto msgs = dec->feed(plain->content);
                for (auto const& m : *msgs) {
                    auto wire = t::HandshakeDecoder::encode(m.type, m.body, 1048584);
                    if (!env->ckeys.transcript.append(*wire)) return false;
                }
            }
            if (mode == 0) {
                // Skip Certificate entirely, send Finished directly -> rejected (invalid_certificate)
                auto hash = env->ckeys.transcript.snapshot();
                auto verify = t::finished_verify_data(env->ckeys.hash, env->ckeys.client_traffic.view(), *hash);
                auto fin = t::HandshakeDecoder::encode(20, verify->view());
                auto enc = env->ckeys.write.seal(t::ContentType::handshake, *fin);
                auto r = sflight->client_finished(*enc);
                return !r && r.error() == t::ServerFlightError::invalid_certificate;
            }
            if (mode == 1) {
                // Non-empty certificate_request_context echoed when server sent empty -> rejected
                c::Bytes bad_ctx{0x01};
                auto ccert = cc->encode_tls13_certificate(bad_ctx);
                auto enc = env->ckeys.write.seal(t::ContentType::handshake, *ccert);
                auto r = sflight->client_finished(*enc);
                return !r && r.error() == t::ServerFlightError::invalid_certificate;
            }
            if (mode == 2) {
                // Unoffered non-empty certificate entry extension -> rejected
                c::Bytes body{0};
                std::size_t const list_size = client_p256.cert_der.size() + 5 + 4;
                put24(body, list_size);
                put24(body, client_p256.cert_der.size());
                body.insert(body.end(), client_p256.cert_der.begin(), client_p256.cert_der.end());
                put16(body, 4); put16(body, 5); put16(body, 0); // bogus status_request ext
                auto ccert = t::HandshakeDecoder::encode(11, body, 1048584);
                auto enc = env->ckeys.write.seal(t::ContentType::handshake, *ccert);
                auto r = sflight->client_finished(*enc);
                return !r && r.error() == t::ServerFlightError::invalid_certificate;
            }
            if (mode == 3) {
                // Non-empty Certificate followed directly by Finished (skipping CertificateVerify) -> rejected
                auto ccert = cc->encode_tls13_certificate({});
                if (!ccert || !env->ckeys.transcript.append(*ccert)) return false;
                auto hash = env->ckeys.transcript.snapshot();
                auto verify = t::finished_verify_data(env->ckeys.hash, env->ckeys.client_traffic.view(), *hash);
                auto fin = t::HandshakeDecoder::encode(20, verify->view());
                c::Bytes combined = *ccert;
                combined.insert(combined.end(), fin->begin(), fin->end());
                auto enc = env->ckeys.write.seal(t::ContentType::handshake, combined);
                auto r = sflight->client_finished(*enc);
                return !r && r.error() == t::ServerFlightError::invalid_signature;
            }
            // mode == 4: Valid client flight fragmented across 3 separate records (and split mid-message!)
            auto ccert = cc->encode_tls13_certificate({});
            if (!ccert || !env->ckeys.transcript.append(*ccert)) return false;
            auto cv_hash = env->ckeys.transcript.snapshot();
            auto cv = cc->sign_tls13(0x0403, env->ckeys.hash, *cv_hash);
            if (!cv || !env->ckeys.transcript.append(*cv)) return false;
            auto fin_hash = env->ckeys.transcript.snapshot();
            auto verify = t::finished_verify_data(env->ckeys.hash, env->ckeys.client_traffic.view(), *fin_hash);
            auto fin = t::HandshakeDecoder::encode(20, verify->view());
            c::Bytes full = *ccert;
            full.insert(full.end(), cv->begin(), cv->end());
            full.insert(full.end(), fin->begin(), fin->end());
            bool done = false;
            for (std::size_t p = 0; p < full.size();) {
                auto n = std::min<std::size_t>(127, full.size() - p);
                auto rec = env->ckeys.write.seal(t::ContentType::handshake, std::span(full).subspan(p, n));
                if (!rec) return false;
                auto r = sflight->client_finished(*rec);
                if (!r) return false;
                done = *r;
                p += n;
                if (p < full.size() && done) return false;
            }
            return done && sflight->peer_certificate() != nullptr &&
                sflight->peer_certificate()->common_name == "alice-p256";
        };

        for (int m = 0; m < 5; ++m) {
            if (!run_server_case(m)) return false;
        }
        return true;
    }

    auto test_client_tls13_cr_rules(TestCert const& server_ca, TestCert const& server_leaf,
        TestCert const& client_p256) -> bool {
        auto scred = t::ServerCredential::create_file_contents(
            {reinterpret_cast<std::uint8_t const*>(server_leaf.cert_pem.data()), server_leaf.cert_pem.size()},
            {reinterpret_cast<std::uint8_t const*>(server_leaf.key_pem.data()), server_leaf.key_pem.size()});
        auto cc = t::ClientCredential::create_pem(client_p256.cert_pem, client_p256.key_pem);
        if (!scred || !cc) return false;
        auto shared_cc = t::make_shared_client_credential(std::move(*cc));

        auto build_client_case = [&](int mode) -> bool {
            c::Bytes raw_priv(32, 0x33);
            auto xkey_c = c::X25519Private::from_bytes(raw_priv);
            auto pub = xkey_c->public_key();
            std::array<std::uint16_t, 1> groups{0x001d};
            auto hello = t::make_client_hello("server.example", {}, groups);
            for (auto& ext : hello->extensions) {
                if (ext.type == 51) {
                    auto ks = t::KeyShare::encode_client(std::array{t::KeyShareEntry{29, {pub->begin(), pub->end()}}});
                    ext.data = std::move(*ks);
                }
            }
            auto ch_wire = t::HandshakeDecoder::encode(1, *hello->encode());
            auto skeys = t::server_handshake_keys(*ch_wire, scred->signature_schemes());
            if (!skeys) return false;
            std::array<std::span<std::uint8_t const>, 1> anchors{server_ca.cert_der};
            auto host = std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>("server.example"), 14);
            auto hs = t::ClientHandshake::create_x25519(*ch_wire, skeys->server_hello, std::move(*xkey_c),
                anchors, t::PeerNameKind::dns, host, server_leaf.valid_time);
            if (!hs) return false;
            hs->set_client_credential(shared_cc);

            // Build custom server flight messages
            c::Bytes ee{8, 0, 0, 2, 0, 0};
            c::Bytes ctx{0x11, 0x22, 0x33};
            auto cr = t::encode_tls13_certificate_request(t::default_client_signature_schemes(), {}, ctx);
            if (!cr) return false;
            c::Bytes cert_body{0};
            put24(cert_body, server_leaf.cert_der.size() + 5);
            put24(cert_body, server_leaf.cert_der.size());
            cert_body.insert(cert_body.end(), server_leaf.cert_der.begin(), server_leaf.cert_der.end());
            cert_body.insert(cert_body.end(), {0, 0});
            auto scert = t::HandshakeDecoder::encode(11, cert_body);

            if (mode == 0) {
                // Duplicate CertificateRequest -> rejected
                c::Bytes flight = ee;
                flight.insert(flight.end(), cr->begin(), cr->end());
                flight.insert(flight.end(), cr->begin(), cr->end());
                auto rec = skeys->write.seal(t::ContentType::handshake, flight);
                auto r = hs->feed(*rec);
                return !r && r.error() == t::ClientHandshakeError::invalid_message;
            }
            if (mode == 1) {
                // CertificateRequest AFTER server Certificate -> rejected
                c::Bytes flight = ee;
                flight.insert(flight.end(), scert->begin(), scert->end());
                flight.insert(flight.end(), cr->begin(), cr->end());
                auto rec = skeys->write.seal(t::ContentType::handshake, flight);
                auto r = hs->feed(*rec);
                return !r && r.error() == t::ClientHandshakeError::invalid_message;
            }
            // mode == 2: Valid CertificateRequest with non-empty context {0x11, 0x22, 0x33}
            if (!skeys->transcript.append(ee) || !skeys->transcript.append(*cr) || !skeys->transcript.append(*scert))
                return false;
            auto scv_hash = skeys->transcript.snapshot();
            auto scv = scred->sign(skeys->signature_scheme, skeys->hash, *scv_hash);
            if (!scv || !skeys->transcript.append(*scv)) return false;
            auto sfin_hash = skeys->transcript.snapshot();
            auto sfin_v = t::finished_verify_data(skeys->hash, skeys->server_traffic.view(), *sfin_hash);
            auto sfin = t::HandshakeDecoder::encode(20, sfin_v->view());
            if (!sfin || !skeys->transcript.append(*sfin)) return false;

            c::Bytes flight = ee;
            flight.insert(flight.end(), cr->begin(), cr->end());
            flight.insert(flight.end(), scert->begin(), scert->end());
            flight.insert(flight.end(), scv->begin(), scv->end());
            flight.insert(flight.end(), sfin->begin(), sfin->end());
            auto rec = skeys->write.seal(t::ContentType::handshake, flight);
            auto res = hs->feed(*rec);
            if (!res || !res->client_finished_record) return false;

            // Decrypt client response and verify echoed context {3, 0x11, 0x22, 0x33} + valid CV + valid Finished!
            auto plain = skeys->read.open(*res->client_finished_record);
            if (!plain || plain->type != t::ContentType::handshake) return false;
            auto dec = t::HandshakeDecoder::create(1048584);
            auto msgs = dec->feed(plain->content);
            if (!msgs || msgs->size() != 3 || (*msgs)[0].type != 11 || (*msgs)[1].type != 15 || (*msgs)[2].type != 20)
                return false;
            auto const& ccert_body = (*msgs)[0].body;
            if (ccert_body.size() < 8 || ccert_body[0] != 3 ||
                ccert_body[1] != 0x11 || ccert_body[2] != 0x22 || ccert_body[3] != 0x33) return false;
            auto ccert_wire = t::HandshakeDecoder::encode(11, ccert_body);
            if (!skeys->transcript.append(*ccert_wire)) return false;
            auto cv_hash = skeys->transcript.snapshot();
            auto cv_wire = t::HandshakeDecoder::encode(15, (*msgs)[1].body);
            if (!t::verify_client_certificate_signature(client_p256.cert_der, skeys->hash, *cv_hash,
                    t::default_client_signature_schemes(), *cv_wire)) return false;
            if (!skeys->transcript.append(*cv_wire)) return false;
            auto cfin_hash = skeys->transcript.snapshot();
            auto expected_fin = t::finished_verify_data(skeys->hash, skeys->client_traffic.view(), *cfin_hash);
            return expected_fin && c::constant_time_equal(expected_fin->view(), (*msgs)[2].body);
        };

        return build_client_case(0) && build_client_case(1) && build_client_case(2);
    }

    auto test_tls12_edge_cases(TestCert const& server_ca, TestCert const& server_leaf,
        TestCert const& client_p256) -> bool {
        auto anchors = t::make_shared_trust_anchors(std::vector<c::Bytes>{server_ca.cert_der});
        auto cc = t::ClientCredential::create_pem(client_p256.cert_pem, client_p256.key_pem);
        if (!cc) return false;
        auto shared_cc = t::make_shared_client_credential(std::move(*cc));

        // Verify ShapedClientProfile with Fingerprint::tls12 builds a valid ClientHandshakeIo carrying client_credential
        t::ClientProfile base{"server.example", anchors, 0x001d, false, {}};
        auto shaped = t::ShapedClientProfile::create(std::move(base), t::Fingerprint::tls12, std::nullopt, shared_cc);
        if (!shaped || !shaped->client_credential()) return false;
        auto hs_io = shaped->handshake(100, 10000, server_leaf.valid_time);
        if (!hs_io || hs_io->pending_output().empty()) return false;

        // Verify TLS 1.2 rejects CertificateRequest arriving BEFORE ServerKeyExchange
        auto client = t::Tls12Client::create("server.example", {}, anchors,
            c::Bytes{'s','e','r','v','e','r','.','e','x','a','m','p','l','e'}, t::PeerNameKind::dns, server_leaf.valid_time);
        if (!client) return false;
        client->set_client_credential(shared_cc);
        c::Bytes sh_body{3, 3};
        sh_body.insert(sh_body.end(), 32, 0x55);
        sh_body.push_back(0);
        put16(sh_body, 0xc02b);
        sh_body.push_back(0);
        c::Bytes sh_exts;
        put16(sh_exts, 23); put16(sh_exts, 0);
        put16(sh_exts, 0xff01); put16(sh_exts, 1); sh_exts.push_back(0);
        put16(sh_body, sh_exts.size());
        sh_body.insert(sh_body.end(), sh_exts.begin(), sh_exts.end());
        auto sh_wire = t::HandshakeDecoder::encode(2, sh_body);
        c::Bytes sc_body;
        put24(sc_body, 3 + server_leaf.cert_der.size());
        put24(sc_body, server_leaf.cert_der.size());
        sc_body.insert(sc_body.end(), server_leaf.cert_der.begin(), server_leaf.cert_der.end());
        auto sc_wire = t::HandshakeDecoder::encode(11, sc_body);
        auto cr_wire = t::encode_tls12_certificate_request(std::array<std::uint8_t, 1>{64}, std::array<std::uint16_t, 1>{0x0403});
        if (!client->feed(plain_record(22, *sh_wire))) return false;
        if (!client->feed(plain_record(22, *sc_wire))) return false;
        // Now in State::key_exchange; sending CertificateRequest (type 13) MUST fail!
        auto bad = client->feed(plain_record(22, *cr_wire));
        return !bad && bad.error() == t::Tls12ClientError::protocol;
    }

    // Pass A regressions: A-M1 (mTLS budget charging), A-M2 (verifier-only pins), L1 (encrypted fatal alert on mTLS failure).
    auto test_pass_a_mtls_budget_pins_and_alert(TestCert const& server_ca, TestCert const& server_leaf,
        TestCert const& client_ca, TestCert const& client_p256) -> bool {
        auto scred = t::ServerCredential::create_file_contents(
            {reinterpret_cast<std::uint8_t const*>(server_leaf.cert_pem.data()), server_leaf.cert_pem.size()},
            {reinterpret_cast<std::uint8_t const*>(server_leaf.key_pem.data()), server_leaf.key_pem.size()});
        auto cc = t::ClientCredential::create_pem(client_p256.cert_pem, client_p256.key_pem);
        if (!scred || !cc) return false;
        auto shared_cc = t::make_shared_client_credential(std::move(*cc));
        auto srv_anchors = t::make_shared_trust_anchors(std::vector<c::Bytes>{server_ca.cert_der});
        auto now_sec = server_leaf.valid_time;

        // A-M2: Verifier-only (NO client_ca_anchors) + certificate_pins MUST still enforce pins!
        auto run_pin_case = [&](std::array<std::uint8_t, 32> pin, bool expect_ok) -> bool {
            t::ClientProfile cprof{"server.example", srv_anchors, 0x001d, false, {"h2"}};
            cprof.client_credential = shared_cc;
            auto client = cprof.handshake(100, 10000, now_sec);
            t::ServerClientAuthConfig auth;
            auth.mode = t::ClientCertMode::require;
            auth.verifier = [](std::span<std::span<std::uint8_t const> const> chain) { return !chain.empty(); };
            auth.certificate_pins = {pin};
            auto server = t::make_server_handshake(*scred, 100, 10000, {}, "h2", {}, std::move(auth));
            if (!client || !server) return false;
            c::Bytes c2s, s2c;
            for (int iter = 0; iter < 128 && (!client->complete() || !server->complete()); ++iter) {
                while (!client->pending_output().empty()) {
                    auto p = client->pending_output(); c2s.insert(c2s.end(), p.begin(), p.end());
                    if (!client->written(p.size(), 100)) return false;
                }
                while (!server->pending_output().empty()) {
                    auto p = server->pending_output(); s2c.insert(s2c.end(), p.begin(), p.end());
                    if (!server->written(p.size(), 100)) return false;
                }
                if (!c2s.empty() && !server->complete() && server->pending_output().empty()) {
                    auto r = server->feed(c2s, 100);
                    if (!r) return !expect_ok && r.error() == t::ServerHandshakeIoError::authentication_failed;
                    c2s.erase(c2s.begin(), c2s.begin() + static_cast<std::ptrdiff_t>(r->consumed));
                }
                if (!s2c.empty() && !client->complete() && client->pending_output().empty()) {
                    auto r = client->feed(s2c, 100);
                    if (!r) return false;
                    s2c.erase(s2c.begin(), s2c.begin() + static_cast<std::ptrdiff_t>(r->consumed));
                }
            }
            return expect_ok && client->complete() && server->complete();
        };
        auto fp = c::digest(c::Hash::sha256, client_p256.cert_der);
        if (!fp || fp->size() != 32) return false;
        std::array<std::uint8_t, 32> good_pin{}, bad_pin{};
        std::ranges::copy(*fp, good_pin.begin());
        bad_pin = good_pin; bad_pin[0] ^= 0xff;
        if (!run_pin_case(good_pin, true)) return false;
        if (!run_pin_case(bad_pin, false)) return false;

        // A-M1: Tight budget on mTLS client certificate reassembly/decoded cert storage fails closed with budget_exceeded and returns to 0.
        {
            auto env = setup_tls13_raw(server_leaf);
            if (!env) return false;
            t::ServerClientAuthConfig auth;
            auth.mode = t::ClientCertMode::require;
            auth.client_ca_anchors = t::make_shared_trust_anchors(std::vector<c::Bytes>{client_ca.cert_der});
            auth.verification_time = client_p256.valid_time;
            // Budget large enough for initial 4096-byte HandshakeDecoder capacity, too small for 64 KiB reassembly.
            auto tight = std::make_shared<memory::Budget>(8192);
            {
                auto sflight = t::ServerFlight::create_with_client_auth_budget(
                    std::move(env->skeys), env->scred, {}, {}, &auth, tight);
                if (!sflight || tight->reserved() == 0) return false;
                c::Bytes huge_hdr{11, 0x01, 0x00, 0x00, 0, 0, 0, 0}; // 65536-byte Certificate message
                auto enc = env->ckeys.write.seal(t::ContentType::handshake, huge_hdr);
                if (!enc) return false;
                auto r = sflight->client_finished(*enc);
                if (r || r.error() != t::ServerFlightError::budget_exceeded) return false;
            }
            if (tight->reserved() != 0) return false;
        }

        // L1: Required mTLS failure seals an encrypted TLS 1.3 fatal alert record (level=2, desc=116 certificate_required)
        // under the server application write epoch (NOT handshake write keys)!
        {
            auto env = setup_tls13_raw(server_leaf);
            if (!env) return false;
            t::ServerClientAuthConfig auth;
            auth.mode = t::ClientCertMode::require;
            auth.client_ca_anchors = t::make_shared_trust_anchors(std::vector<c::Bytes>{client_ca.cert_der});
            auth.verification_time = client_p256.valid_time;
            auto sflight = t::ServerFlight::create_with_client_auth(std::move(env->skeys), env->scred, {}, {}, &auth);
            if (!sflight) return false;
            for (auto const& rec : sflight->records()) {
                if (!env->ckeys.read.open(rec)) return false;
            }
            auto empty_cert = t::encode_empty_tls13_certificate({});
            if (!empty_cert) return false;
            auto enc = env->ckeys.write.seal(t::ContentType::handshake, *empty_cert);
            if (!enc) return false;
            auto r = sflight->client_finished(*enc);
            if (r || r.error() != t::ServerFlightError::invalid_certificate) return false;
            auto [abuf, alen] = sflight->take_alert_record();
            if (alen == 0) return false;
            // Handshake read key MUST NOT decrypt a post-ServerFinished fatal alert.
            if (env->ckeys.read.open(std::span<std::uint8_t const>(abuf.data(), alen))) return false;
        }
        return true;
    }
}

auto main() -> int {
    auto server_ca = mtls_test::make_ca("Edge Server Root CA");
    auto server_leaf = mtls_test::make_leaf("server.example", "DNS:server.example", true, KeyKind::ecdsa_p256, server_ca);
    auto client_ca = mtls_test::make_ca("Edge Client Root CA");
    auto client_p256 = mtls_test::make_leaf("alice-p256", {}, false, KeyKind::ecdsa_p256, client_ca);

    if (!test_server_mtls_rejections_and_fragmentation(server_leaf, client_ca, client_p256)) return 1;
    if (!test_client_tls13_cr_rules(server_ca, server_leaf, client_p256)) return 2;
    if (!test_tls12_edge_cases(server_ca, server_leaf, client_p256)) return 3;
    if (!test_pass_a_mtls_budget_pins_and_alert(server_ca, server_leaf, client_ca, client_p256)) return 4;
    if (!mtls_r2_test::test_r2_mtls_security_and_budget(server_ca, server_leaf, client_ca, client_p256)) return 5;
    std::println("mTLS protocol edge cases and fragmentation tests passed");
}
