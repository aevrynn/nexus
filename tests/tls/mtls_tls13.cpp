#include <sys/stat.h>
#include <unistd.h>
#include "mtls_test_pki.hpp"

import std;
import capy;
import corosio;
import crypto;
import memory.budget;
import tls.certificate_verify;
import tls.client_credential;
import tls.client_handshake_io;
import tls.corosio_client;
import tls.corosio_server_handshake;
import tls.fingerprint;
import tls.handshake;
import tls.hello_config;
import tls.mtls;
import tls.profiles;
import tls.server_flight;
import tls.server_handshake_io;
import tls.server_keys;
import tls.client_keys;

namespace t = tls;
namespace c = ::crypto;
using mtls_test::KeyKind;
using mtls_test::TestCert;

namespace {
    struct HandshakePairResult {
        bool ok = false;
        std::optional<t::ClientHandshakeIoError> client_err;
        std::optional<t::ServerHandshakeIoError> server_err;
        std::optional<t::VerifiedPeerCertificate> peer_cert;
    };

    auto drive_pair(t::ClientHandshakeIo& client, t::ServerHandshakeIo& server, bool exchange_data = true) -> HandshakePairResult {
        HandshakePairResult out;
        c::Bytes c2s, s2c;
        std::uint64_t now = 100;
        for (int iter = 0; iter < 512 && (!client.complete() || !server.complete()); ++iter) {
            bool progress = false;
            while (!client.pending_output().empty()) {
                auto chunk = client.pending_output().first(std::min<std::size_t>(257, client.pending_output().size()));
                c2s.insert(c2s.end(), chunk.begin(), chunk.end());
                if (!client.written(chunk.size(), now)) { out.client_err = t::ClientHandshakeIoError::protocol_error; return out; }
                progress = true;
            }
            while (!server.pending_output().empty()) {
                auto chunk = server.pending_output().first(std::min<std::size_t>(263, server.pending_output().size()));
                s2c.insert(s2c.end(), chunk.begin(), chunk.end());
                if (!server.written(chunk.size(), now)) { out.server_err = t::ServerHandshakeIoError::protocol_error; return out; }
                progress = true;
            }
            if (!c2s.empty() && !server.complete() && server.pending_output().empty()) {
                auto r = server.feed(c2s, now);
                if (!r) { out.server_err = r.error(); return out; }
                if (r->consumed) { c2s.erase(c2s.begin(), c2s.begin() + static_cast<std::ptrdiff_t>(r->consumed)); progress = true; }
            }
            if (!s2c.empty() && !client.complete() && client.pending_output().empty()) {
                auto r = client.feed(s2c, now);
                if (!r) { out.client_err = r.error(); return out; }
                if (r->consumed) { s2c.erase(s2c.begin(), s2c.begin() + static_cast<std::ptrdiff_t>(r->consumed)); progress = true; }
            }
            if (!progress) break;
        }
        if (!client.complete() || !server.complete()) return out;
        if (exchange_data) {
            auto capp = client.take_application_records();
            auto sapp = server.take_application_records();
            if (!capp || !sapp) return out;
            c::Bytes ping{'m', 't', 'l', 's', '-', 'o', 'k'};
            auto enc1 = capp->seal(ping);
            if (!enc1) return out;
            auto dec1 = sapp->open(*enc1);
            if (!dec1 || *dec1 != ping) return out;
            c::Bytes pong{'p', 'o', 'n', 'g'};
            auto enc2 = sapp->seal(pong);
            if (!enc2) return out;
            auto dec2 = capp->open(*enc2);
            if (!dec2 || *dec2 != pong) return out;
        }
        out.peer_cert = server.take_peer_certificate();
        out.ok = true;
        return out;
    }

    auto test_credential_loading(TestCert const& client_ca, TestCert const& client_p256,
        TestCert const& client_p384, TestCert const& client_ed25519, TestCert const& client_rsa,
        TestCert const& inter_ca, TestCert const& chained_leaf) -> bool {
        // Inline PEM loading for all 4 key types
        for (auto const* tc : {&client_p256, &client_p384, &client_ed25519, &client_rsa}) {
            auto cred = t::ClientCredential::create_pem(tc->cert_pem, tc->key_pem);
            if (!cred || !cred->valid() || !cred->scheme() || cred->certificate().empty()) return false;
            auto cloned = cred->clone();
            if (!cloned || !std::ranges::equal(cloned->certificate(), cred->certificate())) return false;
        }
        // Multi-cert PEM chain (leaf + intermediate)
        auto chain_pem = chained_leaf.cert_pem + inter_ca.cert_pem;
        auto chain_cred = t::ClientCredential::create_pem(chain_pem, chained_leaf.key_pem);
        if (!chain_cred || chain_cred->chain().size() != 1 || chain_cred->chain()[0] != inter_ca.cert_der) return false;

        // Mismatched cert & private key MUST be rejected
        auto mismatch = t::ClientCredential::create_pem(client_p256.cert_pem, client_p384.key_pem);
        if (mismatch || mismatch.error() != t::ClientCredentialError::key_mismatch) return false;
        auto mismatch_der = t::ClientCredential::create(client_p256.cert_der, client_rsa.key_der);
        if (mismatch_der || mismatch_der.error() != t::ClientCredentialError::key_mismatch) return false;

        // Invalid PEM rejected
        if (t::ClientCredential::create_pem("not a cert", client_p256.key_pem)) return false;
        if (t::ClientCredential::create_pem(client_p256.cert_pem, "not a key")) return false;

        // The OS controls read access, including group-readable service credentials.
        auto dir = std::filesystem::temp_directory_path() / ("nexus-mtls-test-" + std::to_string(::getpid()));
        std::filesystem::create_directories(dir);
        struct Cleanup { std::filesystem::path d; ~Cleanup() { std::error_code ec; std::filesystem::remove_all(d, ec); } } cleanup{dir};
        auto cert_path = dir / "client.crt";
        auto key_path = dir / "client.key";
        { std::ofstream f(cert_path, std::ios::binary); f << client_p256.cert_pem; }
        { std::ofstream f(key_path, std::ios::binary); f << client_p256.key_pem; }
        ::chmod(key_path.c_str(), 0640);
        if (!t::ClientCredential::load_files(cert_path.string(), key_path.string())) return false;
        ::chmod(key_path.c_str(), 0600);
        auto from_files = t::load_client_credential(cert_path.string(), key_path.string());
        if (!from_files || !std::ranges::equal(from_files->certificate(), client_p256.cert_der)) return false;

        // ServerClientAuthConfig::valid() checks
        t::ServerClientAuthConfig invalid_cfg;
        invalid_cfg.mode = t::ClientCertMode::require;
        if (invalid_cfg.valid()) return false; // neither anchors nor verifier
        invalid_cfg.client_ca_anchors = t::make_shared_trust_anchors(std::vector<c::Bytes>{client_ca.cert_der});
        if (!invalid_cfg.valid()) return false;
        invalid_cfg.signature_algorithms = {0x0401}; // PKCS#1 v1.5 invalid for TLS 1.3
        if (invalid_cfg.valid()) return false;
        return true;
    }

    auto test_tls13_mtls_matrix(TestCert const& server_ca, TestCert const& server_leaf,
        TestCert const& client_ca, TestCert const& rogue_ca,
        TestCert const& client_p256, TestCert const& client_p384, TestCert const& client_ed25519,
        TestCert const& client_rsa, TestCert const& inter_ca, TestCert const& chained_leaf,
        TestCert const& rogue_client) -> bool {
        auto server_cred = t::ServerCredential::create_file_contents(
            {reinterpret_cast<std::uint8_t const*>(server_leaf.cert_pem.data()), server_leaf.cert_pem.size()},
            {reinterpret_cast<std::uint8_t const*>(server_leaf.key_pem.data()), server_leaf.key_pem.size()});
        if (!server_cred) return false;
        auto server_anchors = t::make_shared_trust_anchors(std::vector<c::Bytes>{server_ca.cert_der});
        auto client_anchors = t::make_shared_trust_anchors(std::vector<c::Bytes>{client_ca.cert_der});
        auto now_sec = server_leaf.valid_time;

        auto make_client_profile = [&](t::SharedClientCredential cred) -> std::optional<t::ShapedClientProfile> {
            t::ClientProfile base{"server.example", server_anchors, 0x001d, false, {"h2"}};
            auto shaped = t::ShapedClientProfile::create(std::move(base), t::Fingerprint::native, std::nullopt,
                cred ? std::optional{std::move(cred)} : std::nullopt);
            if (!shaped) return std::nullopt;
            return std::move(*shaped);
        };

        auto make_server_auth = [&](t::ClientCertMode mode, bool advertise_cas = false) {
            t::ServerClientAuthConfig cfg;
            cfg.mode = mode;
            cfg.client_ca_anchors = client_anchors;
            cfg.advertise_ca_names = advertise_cas;
            cfg.verification_time = now_sec;
            return cfg;
        };

        // 1. Full mTLS handshakes for ECDSA P-256, ECDSA P-384, Ed25519, RSA-PSS
        struct Case { TestCert const* cert; std::string_view expected_cn; bool adv_ca; };
        std::array cases{
            Case{&client_p256, "alice-p256", true},
            Case{&client_p384, "alice-p384", false},
            Case{&client_ed25519, "alice-ed25519", true},
            Case{&client_rsa, "alice-rsa", false},
        };
        for (auto const& tc : cases) {
            auto cc = t::ClientCredential::create_pem(tc.cert->cert_pem, tc.cert->key_pem);
            if (!cc) return false;
            auto shared_cc = t::make_shared_client_credential(std::move(*cc));
            auto profile = make_client_profile(shared_cc);
            if (!profile) return false;
            auto client = profile->handshake(100, 10000, now_sec);
            auto budget = std::make_shared<memory::Budget>(4 * 1024 * 1024);
            auto server = t::make_server_handshake(*server_cred, 100, 10000, budget, "h2", {},
                make_server_auth(t::ClientCertMode::require, tc.adv_ca));
            if (!client || !server) return false;
            auto res = drive_pair(*client, *server, true);
            if (!res.ok || !res.peer_cert) return false;
            if (res.peer_cert->common_name != tc.expected_cn) return false;
            if (res.peer_cert->leaf_der != tc.cert->cert_der) return false;
            auto expected_fp = c::digest(c::Hash::sha256, tc.cert->cert_der);
            if (!expected_fp || !std::ranges::equal(res.peer_cert->sha256_fingerprint, *expected_fp)) return false;
            if (res.peer_cert->subject_der.empty()) return false;
            // While res.peer_cert is still live, its budget charge must remain reserved; releasing it returns budget to 0.
            if (budget->reserved() != t::peer_certificate_charge(*res.peer_cert)) return false;
            res.peer_cert.reset();
            if (budget->reserved() != 0) return false;
        }

        // 2. Multi-cert chain (leaf + intermediate) + ClientHandshakeConfig
        {
            auto chain_pem = chained_leaf.cert_pem + inter_ca.cert_pem;
            auto cc = t::ClientCredential::create_pem(chain_pem, chained_leaf.key_pem);
            if (!cc) return false;
            auto shared_cc = t::make_shared_client_credential(std::move(*cc));
            std::array<std::uint16_t, 1> groups{0x001d};
            std::array<std::string_view, 1> alpn{"h2"};
            auto hello = t::make_client_hello("server.example", alpn, groups);
            if (!hello) return false;
            t::ClientHandshakeConfig cfg{
                std::move(*hello),
                std::vector<c::Bytes>{server_ca.cert_der},
                c::Bytes{'s','e','r','v','e','r','.','e','x','a','m','p','l','e'},
                t::PeerNameKind::dns,
                now_sec,
                0x001d,
                shared_cc
            };
            auto session = t::ClientSessionHandshake::create(std::move(cfg));
            if (!session) return false;
            auto client = t::ClientHandshakeIo::create(std::move(*session), 100, 10000);
            auto server = t::make_server_handshake(*server_cred, 100, 10000, {}, "h2", {},
                make_server_auth(t::ClientCertMode::require));
            if (!client || !server) return false;
            auto res = drive_pair(*client, *server, true);
            if (!res.ok || !res.peer_cert || res.peer_cert->common_name != "alice-chained" ||
                res.peer_cert->chain_der.size() != 1 || res.peer_cert->chain_der[0] != inter_ca.cert_der) return false;
        }

        // 3. Optional mode: client has NO cert -> empty Certificate succeeds
        {
            auto profile = make_client_profile({});
            if (!profile) return false;
            auto client = profile->handshake(100, 10000, now_sec);
            auto server = t::make_server_handshake(*server_cred, 100, 10000, {}, "h2", {},
                make_server_auth(t::ClientCertMode::optional));
            if (!client || !server) return false;
            auto res = drive_pair(*client, *server, true);
            if (!res.ok || res.peer_cert.has_value()) return false;
        }

        // 4. Optional mode: client has P-256 cert, server only offers Ed25519 -> empty Certificate succeeds
        {
            auto cc = t::ClientCredential::create_pem(client_p256.cert_pem, client_p256.key_pem);
            auto profile = make_client_profile(t::make_shared_client_credential(std::move(*cc)));
            auto auth = make_server_auth(t::ClientCertMode::optional);
            auth.signature_algorithms = {0x0807};
            auto client = profile->handshake(100, 10000, now_sec);
            auto server = t::make_server_handshake(*server_cred, 100, 10000, {}, "h2", {}, std::move(auth));
            if (!client || !server) return false;
            auto res = drive_pair(*client, *server, true);
            if (!res.ok || res.peer_cert.has_value()) return false;
        }

        // 5. Require mode: client has NO cert -> server rejects empty Certificate
        {
            auto profile = make_client_profile({});
            auto client = profile->handshake(100, 10000, now_sec);
            auto server = t::make_server_handshake(*server_cred, 100, 10000, {}, "h2", {},
                make_server_auth(t::ClientCertMode::require));
            if (!client || !server) return false;
            auto res = drive_pair(*client, *server, false);
            if (res.ok || res.server_err != t::ServerHandshakeIoError::authentication_failed || server->peer_certificate()) return false;
        }

        // 6. Require mode: client cert signed by untrusted CA -> server rejects
        {
            (void)rogue_ca;
            auto cc = t::ClientCredential::create_pem(rogue_client.cert_pem, rogue_client.key_pem);
            auto profile = make_client_profile(t::make_shared_client_credential(std::move(*cc)));
            auto client = profile->handshake(100, 10000, now_sec);
            auto server = t::make_server_handshake(*server_cred, 100, 10000, {}, "h2", {},
                make_server_auth(t::ClientCertMode::require));
            if (!client || !server) return false;
            auto res = drive_pair(*client, *server, false);
            if (res.ok || res.server_err != t::ServerHandshakeIoError::authentication_failed) return false;
        }

        // 7. Custom verifier callback (allow & deny) + SHA-256 certificate pin
        {
            auto cc = t::ClientCredential::create_pem(client_ed25519.cert_pem, client_ed25519.key_pem);
            auto shared_cc = t::make_shared_client_credential(std::move(*cc));
            auto profile = make_client_profile(shared_cc);
            bool verifier_called = false;
            auto auth = make_server_auth(t::ClientCertMode::require);
            auth.verifier = [&](std::span<std::span<std::uint8_t const> const> chain) {
                verifier_called = true;
                return !chain.empty() && std::ranges::equal(chain[0], client_ed25519.cert_der);
            };
            auto fp = c::digest(c::Hash::sha256, client_ed25519.cert_der);
            std::array<std::uint8_t, 32> pin{};
            std::ranges::copy(*fp, pin.begin());
            auth.certificate_pins = {pin};
            auto client = profile->handshake(100, 10000, now_sec);
            auto server = t::make_server_handshake(*server_cred, 100, 10000, {}, "h2", {}, auth);
            if (!client || !server) return false;
            auto res = drive_pair(*client, *server, true);
            if (!res.ok || !verifier_called || !res.peer_cert) return false;

            // Deny verifier -> rejected
            auto deny_auth = make_server_auth(t::ClientCertMode::require);
            deny_auth.verifier = [](std::span<std::span<std::uint8_t const> const>) { return false; };
            auto c2 = profile->handshake(100, 10000, now_sec);
            auto s2 = t::make_server_handshake(*server_cred, 100, 10000, {}, "h2", {}, std::move(deny_auth));
            if (!c2 || !s2) return false;
            auto r2 = drive_pair(*c2, *s2, false);
            if (r2.ok || r2.server_err != t::ServerHandshakeIoError::authentication_failed) return false;

            // Wrong pin -> rejected
            pin[0] ^= 0xff;
            auth.certificate_pins = {pin};
            auto c3 = profile->handshake(100, 10000, now_sec);
            auto s3 = t::make_server_handshake(*server_cred, 100, 10000, {}, "h2", {}, std::move(auth));
            if (!c3 || !s3) return false;
            auto r3 = drive_pair(*c3, *s3, false);
            if (r3.ok || r3.server_err != t::ServerHandshakeIoError::authentication_failed) return false;
        }
        return true;
    }

    auto test_tampered_cv_and_protocol_rules(TestCert const& server_leaf, TestCert const& client_ca,
        TestCert const& client_p256) -> bool {
        auto server_cred = t::ServerCredential::create_file_contents(
            {reinterpret_cast<std::uint8_t const*>(server_leaf.cert_pem.data()), server_leaf.cert_pem.size()},
            {reinterpret_cast<std::uint8_t const*>(server_leaf.key_pem.data()), server_leaf.key_pem.size()});
        auto cc = t::ClientCredential::create_pem(client_p256.cert_pem, client_p256.key_pem);
        if (!server_cred || !cc) return false;

        // 1. Server rejects tampered client CertificateVerify signature
        {
            auto xkey = c::X25519Private::generate();
            auto pub = xkey->public_key();
            std::array<std::uint16_t, 1> groups{0x001d};
            auto hello = t::make_client_hello("server.example", {}, groups);
            if (!hello) return false;
            for (auto& ext : hello->extensions) {
                if (ext.type == 51) {
                    auto ks = t::KeyShare::encode_client(std::array{t::KeyShareEntry{29, {pub->begin(), pub->end()}}});
                    ext.data = std::move(*ks);
                }
            }
            auto ch_body = hello->encode();
            auto ch_wire = t::HandshakeDecoder::encode(1, *ch_body);
            auto skeys = t::server_handshake_keys(*ch_wire, server_cred->signature_schemes());
            auto ckeys = t::client_handshake_keys(*ch_wire, skeys->server_hello, std::move(*xkey));
            t::ServerClientAuthConfig auth;
            auth.mode = t::ClientCertMode::require;
            auth.client_ca_anchors = t::make_shared_trust_anchors(std::vector<c::Bytes>{client_ca.cert_der});
            auth.verification_time = client_p256.valid_time;
            auto sflight = t::ServerFlight::create_with_client_auth(std::move(*skeys), *server_cred, {}, {}, &auth);
            if (!sflight) return false;

            auto dec = t::HandshakeDecoder::create(1048584);
            bool saw_cr = false;
            for (auto const& rec : sflight->records()) {
                auto plain = ckeys->read.open(rec);
                auto msgs = dec->feed(plain->content);
                for (auto const& m : *msgs) {
                    auto wire = t::HandshakeDecoder::encode(m.type, m.body, 1048584);
                    if (m.type == 13) saw_cr = true;
                    if (!ckeys->transcript.append(*wire)) return false;
                }
            }
            if (!saw_cr) return false;

            auto ccert = cc->encode_tls13_certificate({});
            if (!ccert || !ckeys->transcript.append(*ccert)) return false;
            auto cv_hash = ckeys->transcript.snapshot();
            auto cv = cc->sign_tls13(0x0403, ckeys->hash, *cv_hash);
            if (!cv) return false;
            // Tamper last byte of signature!
            cv->back() ^= 0x01;
            if (!ckeys->transcript.append(*cv)) return false;
            auto fin_hash = ckeys->transcript.snapshot();
            auto verify = t::finished_verify_data(ckeys->hash, ckeys->client_traffic.view(), *fin_hash);
            auto fin = t::HandshakeDecoder::encode(20, verify->view());
            c::Bytes cflight = *ccert;
            cflight.insert(cflight.end(), cv->begin(), cv->end());
            cflight.insert(cflight.end(), fin->begin(), fin->end());
            auto enc = ckeys->write.seal(t::ContentType::handshake, cflight);
            auto accepted = sflight->client_finished(*enc);
            if (accepted || accepted.error() != t::ServerFlightError::invalid_signature) return false;
        }

        // 2. Reject CertificateRequest on PSK-resumed ClientAuth (RFC 8446 §4.3.2)
        {
            auto tr = t::Transcript::create(c::Hash::sha256);
            auto resumed = t::ClientAuth::resumed(c::Hash::sha256, std::move(*tr),
                t::Secret(c::Bytes(32, 1)), t::Secret(c::Bytes(32, 2)));
            auto cr = t::encode_tls13_certificate_request(t::default_client_signature_schemes());
            if (!cr) return false;
            auto r = resumed.certificate_request(*cr);
            if (r || r.error() != t::ClientAuthError::invalid_state) return false;
        }

        // 3. Parse/encode CertificateRequest edge cases & non-empty context echo
        {
            c::Bytes ctx{0xaa, 0xbb, 0xcc};
            auto cr = t::encode_tls13_certificate_request(t::default_client_signature_schemes(), {}, ctx);
            if (!cr) return false;
            auto parsed = t::parse_tls13_certificate_request(*cr);
            if (!parsed || parsed->context != ctx || parsed->signature_algorithms.size() != 7) return false;
            // Empty cert echoes context
            auto empty_cert = t::encode_empty_tls13_certificate(ctx);
            if (!empty_cert || empty_cert->size() != 11 || (*empty_cert)[4] != 3 ||
                (*empty_cert)[5] != 0xaa || (*empty_cert)[6] != 0xbb || (*empty_cert)[7] != 0xcc) return false;
            // Missing signature_algorithms ext 13 -> rejected
            c::Bytes bad_cr{13, 0, 0, 7, 0, 0, 4, 0, 47, 0, 0};
            if (t::parse_tls13_certificate_request(bad_cr)) return false;
        }
        return true;
    }

    auto test_corosio_mtls_loopback(TestCert const& server_ca, TestCert const& server_leaf,
        TestCert const& client_ca, TestCert const& client_ed25519) -> bool {
        auto server_cred = t::ServerCredential::create_file_contents(
            {reinterpret_cast<std::uint8_t const*>(server_leaf.cert_pem.data()), server_leaf.cert_pem.size()},
            {reinterpret_cast<std::uint8_t const*>(server_leaf.key_pem.data()), server_leaf.key_pem.size()});
        auto cc = t::ClientCredential::create_pem(client_ed25519.cert_pem, client_ed25519.key_pem);
        if (!server_cred || !cc) return false;
        auto now_sec = server_leaf.valid_time;

        corosio::io_context io;
        corosio::tcp_acceptor acceptor(io);
        if (acceptor.open() || acceptor.bind(corosio::endpoint(corosio::ipv4_address::loopback(), 0)) ||
            acceptor.listen()) return false;
        auto port = acceptor.local_endpoint().port();

        auto now_ms = [] {
            return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count());
        };
        auto t0 = now_ms();
        auto deadline = t0 + 5000;

        t::ServerClientAuthConfig srv_auth;
        srv_auth.mode = t::ClientCertMode::require;
        srv_auth.client_ca_anchors = t::make_shared_trust_anchors(std::vector<c::Bytes>{client_ca.cert_der});
        srv_auth.verification_time = now_sec;
        auto server_hs = t::make_server_handshake(*server_cred, t0, deadline, {}, "h2", {}, std::move(srv_auth));

        t::ClientProfile prof{"server.example", t::make_shared_trust_anchors(std::vector<c::Bytes>{server_ca.cert_der}),
            0x001d, false, {"h2"}};
        prof.client_credential = t::make_shared_client_credential(std::move(*cc));
        auto client_hs = prof.handshake(t0, deadline, now_sec);
        if (!server_hs || !client_hs) return false;

        bool server_ok = false, client_ok = false;
        std::string observed_cn;

        auto server_task = [&]() -> capy::task<> {
            auto [ec, peer] = co_await acceptor.accept();
            if (ec) co_return;
            auto res = co_await t::detail::server_handshake(peer, *server_hs);
            if (!res || !res->peer_certificate) co_return;
            observed_cn = res->peer_certificate->common_name;
            server_ok = true;
            peer.close();
            acceptor.close();
        };

        auto client_task = [&]() -> capy::task<> {
            t::detail::OwnedClient client(io, std::move(*client_hs));
            auto res = co_await client.start(corosio::endpoint(corosio::ipv4_address::loopback(), port));
            if (res) client_ok = true;
        };

        capy::run_async(io.get_executor())(server_task());
        capy::run_async(io.get_executor())(client_task());
        io.run();
        return server_ok && client_ok && observed_cn == "alice-ed25519";
    }
}

auto main() -> int {
    auto server_ca = mtls_test::make_ca("Test Server Root CA");
    auto server_leaf = mtls_test::make_leaf("server.example", "DNS:server.example", true, KeyKind::ecdsa_p256, server_ca);
    auto client_ca = mtls_test::make_ca("Test Client Root CA");
    auto rogue_ca = mtls_test::make_ca("Rogue Untrusted CA");
    auto inter_ca = mtls_test::make_intermediate_ca("Test Client Intermediate CA", client_ca);
    auto client_p256 = mtls_test::make_leaf("alice-p256", {}, false, KeyKind::ecdsa_p256, client_ca);
    auto client_p384 = mtls_test::make_leaf("alice-p384", {}, false, KeyKind::ecdsa_p384, client_ca);
    auto client_ed25519 = mtls_test::make_leaf("alice-ed25519", {}, false, KeyKind::ed25519, client_ca);
    auto client_rsa = mtls_test::make_leaf("alice-rsa", {}, false, KeyKind::rsa_2048, client_ca);
    auto chained_leaf = mtls_test::make_leaf("alice-chained", {}, false, KeyKind::ecdsa_p256, inter_ca);
    auto rogue_client = mtls_test::make_leaf("mallory", {}, false, KeyKind::ecdsa_p256, rogue_ca);

    if (!test_credential_loading(client_ca, client_p256, client_p384, client_ed25519, client_rsa, inter_ca, chained_leaf)) return 1;
    if (!test_tls13_mtls_matrix(server_ca, server_leaf, client_ca, rogue_ca,
            client_p256, client_p384, client_ed25519, client_rsa, inter_ca, chained_leaf, rogue_client)) return 2;
    if (!test_tampered_cv_and_protocol_rules(server_leaf, client_ca, client_p256)) return 3;
    if (!test_corosio_mtls_loopback(server_ca, server_leaf, client_ca, client_ed25519)) return 4;
    std::println("TLS 1.3 Client + Server mTLS unit and Corosio loopback tests passed");
}
