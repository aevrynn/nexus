#pragma once
#include "mtls_test_pki.hpp"

import std;
import crypto;
import memory.budget;
import tls.client_credential;
import tls.client_handshake_io;
import tls.mtls;
import tls.profiles;
import tls.server_flight;
import tls.server_handshake_io;

namespace mtls_r2_test {
    namespace t = tls;
    namespace c = ::crypto;
    using mtls_test::TestCert;

    inline auto test_r2_mtls_security_and_budget(
        TestCert const& server_ca, TestCert const& server_leaf,
        TestCert const& client_ca, TestCert const& client_p256) -> bool {
        auto scred = t::ServerCredential::create_file_contents(
            {reinterpret_cast<std::uint8_t const*>(server_leaf.cert_pem.data()), server_leaf.cert_pem.size()},
            {reinterpret_cast<std::uint8_t const*>(server_leaf.key_pem.data()), server_leaf.key_pem.size()});
        if (!scred) return false;
        auto srv_anchors = t::make_shared_trust_anchors(std::vector<c::Bytes>{server_ca.cert_der});
        auto now_sec = server_leaf.valid_time;

        // 1. Custom-verifier mTLS pins MUST match ONLY leaf (chain[0]), NEVER unverified chain[1].
        {
            auto chain_pem = client_p256.cert_pem + client_ca.cert_pem;
            auto cc = t::ClientCredential::create_pem(chain_pem, client_p256.key_pem);
            if (!cc) return false;
            auto shared_cc = t::make_shared_client_credential(std::move(*cc));

            auto extra_fp = c::digest(c::Hash::sha256, client_ca.cert_der);
            auto leaf_fp = c::digest(c::Hash::sha256, client_p256.cert_der);
            if (!extra_fp || extra_fp->size() != 32 || !leaf_fp || leaf_fp->size() != 32) return false;
            std::array<std::uint8_t, 32> extra_pin{}, leaf_pin{};
            std::ranges::copy(*extra_fp, extra_pin.begin());
            std::ranges::copy(*leaf_fp, leaf_pin.begin());

            auto run_case = [&](std::array<std::uint8_t, 32> pin, bool expect_ok) -> bool {
                t::ClientProfile cprof{"server.example", srv_anchors, 0x001d, false, {"h2"}};
                cprof.client_credential = shared_cc;
                auto client = cprof.handshake(100, 10000, now_sec);
                t::ServerClientAuthConfig auth;
                auth.mode = t::ClientCertMode::require;
                auth.verifier = [](std::span<std::span<std::uint8_t const> const> chain) { return chain.size() == 2; };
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
            // Pinning chain[1] in verifier-only mode MUST fail!
            if (!run_case(extra_pin, false)) return false;
            // Pinning chain[0] (leaf) in verifier-only mode MUST succeed!
            if (!run_case(leaf_pin, true)) return false;
        }

        // 2. Fatal alert after server Finished MUST be sealed with server application write epoch
        //    so a TLS 1.3 client reading via ApplicationRecords receives alert 116 (certificate_required).
        {
            t::ClientProfile cprof{"server.example", srv_anchors, 0x001d, false, {"h2"}};
            auto client = cprof.handshake(100, 10000, now_sec);
            t::ServerClientAuthConfig auth;
            auth.mode = t::ClientCertMode::require;
            auth.client_ca_anchors = t::make_shared_trust_anchors(std::vector<c::Bytes>{client_ca.cert_der});
            auth.verification_time = client_p256.valid_time;
            auto server = t::make_server_handshake(*scred, 100, 10000, {}, "h2", {}, std::move(auth));
            if (!client || !server) return false;
            c::Bytes c2s, s2c;
            std::optional<c::Bytes> fatal_alert;
            for (int iter = 0; iter < 128; ++iter) {
                while (!client->pending_output().empty()) {
                    auto p = client->pending_output(); c2s.insert(c2s.end(), p.begin(), p.end());
                    if (!client->written(p.size(), 100)) return false;
                }
                while (!server->pending_output().empty()) {
                    auto p = server->pending_output(); s2c.insert(s2c.end(), p.begin(), p.end());
                    if (!server->written(p.size(), 100)) return false;
                }
                if (!s2c.empty() && !client->complete() && client->pending_output().empty()) {
                    auto r = client->feed(s2c, 100);
                    if (!r) return false;
                    s2c.erase(s2c.begin(), s2c.begin() + static_cast<std::ptrdiff_t>(r->consumed));
                }
                if (!c2s.empty() && !server->complete() && server->pending_output().empty()) {
                    auto r = server->feed(c2s, 100);
                    if (!r) {
                        if (r.error() != t::ServerHandshakeIoError::authentication_failed) return false;
                        fatal_alert = server->take_fatal_alert();
                        break;
                    }
                    c2s.erase(c2s.begin(), c2s.begin() + static_cast<std::ptrdiff_t>(r->consumed));
                }
            }
            if (!client->complete() || !fatal_alert || fatal_alert->empty()) return false;
            auto capp = client->take_application_records();
            if (!capp) return false;
            auto ev = capp->open_event(*fatal_alert);
            if (!ev || ev->kind != t::ApplicationEventKind::fatal_alert || ev->alert_description != 116)
                return false;
        }

        // 3 & 4. take_application_records() preserves peer_certificate AND take_peer_certificate()
        //        transfers its budget reservation to the caller until destruction.
        {
            auto cc = t::ClientCredential::create_pem(client_p256.cert_pem, client_p256.key_pem);
            if (!cc) return false;
            t::ClientProfile cprof{"server.example", srv_anchors, 0x001d, false, {"h2"}};
            cprof.client_credential = t::make_shared_client_credential(std::move(*cc));
            auto client = cprof.handshake(100, 10000, now_sec);
            t::ServerClientAuthConfig auth;
            auth.mode = t::ClientCertMode::require;
            auth.client_ca_anchors = t::make_shared_trust_anchors(std::vector<c::Bytes>{client_ca.cert_der});
            auth.verification_time = client_p256.valid_time;
            auto budget = std::make_shared<memory::Budget>(1024u * 1024u);
            auto cred_copy = scred->clone();
            if (!client || !cred_copy) return false;
            auto server = t::ServerHandshakeIo::create(std::move(*cred_copy), 100, 10000, "h2",
                t::ServerCredential::max_certificate_list_size, budget);
            if (!server || !server->set_client_auth(std::move(auth))) return false;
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
                    if (!r) return false;
                    c2s.erase(c2s.begin(), c2s.begin() + static_cast<std::ptrdiff_t>(r->consumed));
                }
                if (!s2c.empty() && !client->complete() && client->pending_output().empty()) {
                    auto r = client->feed(s2c, 100);
                    if (!r) return false;
                    s2c.erase(s2c.begin(), s2c.begin() + static_cast<std::ptrdiff_t>(r->consumed));
                }
            }
            if (!server->complete()) return false;
            // Call take_application_records() BEFORE take_peer_certificate(): cert MUST remain available!
            auto sapp = server->take_application_records();
            if (!sapp || !server->peer_certificate()) return false;
            auto taken = server->take_peer_certificate();
            if (!taken || taken->common_name != "alice-p256") return false;
            auto const expected_charge = t::peer_certificate_charge(*taken);
            if (expected_charge == 0) return false;
            // Destroy both ServerHandshakeIo and ApplicationRecords; cert reservation MUST still be held!
            server = std::unexpected(t::ServerHandshakeIoError::canceled);
            sapp = std::unexpected(t::ServerHandshakeIoError::canceled);
            if (budget->reserved() != expected_charge) return false;
            taken.reset();
            if (budget->reserved() != 0) return false;
        }
        return true;
    }
}
