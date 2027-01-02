#pragma once

namespace {
    auto encode_spki_pem(std::span<std::uint8_t const> der) -> std::string {
        constexpr char kAlpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string b64;
        b64.reserve(((der.size() + 2) / 3) * 4);
        for (std::size_t i = 0; i < der.size(); i += 3) {
            auto rem = der.size() - i;
            unsigned v = unsigned(der[i]) << 16;
            if (rem > 1) v |= unsigned(der[i + 1]) << 8;
            if (rem > 2) v |= der[i + 2];
            b64 += kAlpha[(v >> 18) & 63];
            b64 += kAlpha[(v >> 12) & 63];
            b64 += rem > 1 ? kAlpha[(v >> 6) & 63] : '=';
            b64 += rem > 2 ? kAlpha[v & 63] : '=';
        }
        std::string out = "-----BEGIN PUBLIC KEY-----\n";
        for (std::size_t i = 0; i < b64.size(); i += 64) {
            out += b64.substr(i, std::min<std::size_t>(64, b64.size() - i));
            out += '\n';
        }
        return out + "-----END PUBLIC KEY-----\n";
    }

    auto verify_certverify_still_enforced(
        std::span<std::uint8_t const> leaf_der,
        std::span<std::uint8_t const> expected_spki,
        tls::ServerCredential const& cred) -> bool {
        auto make_transcript = []() -> std::optional<tls::Transcript> {
            auto tr = tls::Transcript::create(::crypto::Hash::sha256);
            std::vector<std::uint8_t> ch{1, 0, 0, 0}, sh{2, 0, 0, 0}, ee{8, 0, 0, 2, 0, 0};
            if (!tr || !tr->append(ch) || !tr->append(sh) || !tr->append(ee)) return std::nullopt;
            return std::move(*tr);
        };
        auto make_auth = [&]() -> std::optional<tls::ClientAuth> {
            auto tr = make_transcript();
            if (!tr) return std::nullopt;
            return tls::ClientAuth(::crypto::Hash::sha256, std::move(*tr),
                tls::Secret(std::vector<std::uint8_t>(32, 0x11)), tls::Secret(std::vector<std::uint8_t>(32, 0x22)));
        };
        std::size_t list_len = 3 + leaf_der.size() + 2;
        std::size_t body_len = 1 + 3 + list_len;
        std::vector<std::uint8_t> cert_msg{
            11,
            static_cast<std::uint8_t>((body_len >> 16) & 0xff),
            static_cast<std::uint8_t>((body_len >> 8) & 0xff),
            static_cast<std::uint8_t>(body_len & 0xff),
            0,
            static_cast<std::uint8_t>((list_len >> 16) & 0xff),
            static_cast<std::uint8_t>((list_len >> 8) & 0xff),
            static_cast<std::uint8_t>(list_len & 0xff),
            static_cast<std::uint8_t>((leaf_der.size() >> 16) & 0xff),
            static_cast<std::uint8_t>((leaf_der.size() >> 8) & 0xff),
            static_cast<std::uint8_t>(leaf_der.size() & 0xff),
        };
        cert_msg.insert(cert_msg.end(), leaf_der.begin(), leaf_der.end());
        cert_msg.push_back(0);
        cert_msg.push_back(0);

        auto spki_verifier = [&](std::span<std::span<std::uint8_t const> const> chain) {
            return tls::verify_server_certificate_spki(chain, expected_spki);
        };
        std::vector<std::uint8_t> dummy_fin(36, 0x55);
        dummy_fin[0] = 20; dummy_fin[1] = 0; dummy_fin[2] = 0; dummy_fin[3] = 32;
        std::array<std::uint16_t, 1> offered{0x0403};

        // 1. Skipping CertificateVerify after SPKI match must fail with invalid_state.
        auto auth1 = make_auth();
        if (!auth1 || !auth1->certificate_with(cert_msg, spki_verifier)) return false;
        auto skip_res = auth1->server_finished(dummy_fin);
        if (skip_res || skip_res.error() != tls::ClientAuthError::invalid_state) return false;

        // 2. Forged CertificateVerify signature after SPKI match must fail with invalid_signature.
        auto auth2 = make_auth();
        if (!auth2 || !auth2->certificate_with(cert_msg, spki_verifier)) return false;
        std::vector<std::uint8_t> bad_cv{15, 0, 0, 72, 0x04, 0x03, 0, 68};
        bad_cv.insert(bad_cv.end(), 68, 0xaa);
        auto sig_res = auth2->certificate_verify(bad_cv, offered);
        if (sig_res || sig_res.error() != tls::ClientAuthError::invalid_signature) return false;
        if (auth2->server_finished(dummy_fin)) return false;

        // 3. Valid CertificateVerify after SPKI match succeeds, then bogus Finished must fail with invalid_finished.
        auto tr_sign = make_transcript();
        if (!tr_sign || !tr_sign->append(cert_msg)) return false;
        auto snap = tr_sign->snapshot();
        if (!snap) return false;
        auto valid_cv = cred.sign(::crypto::Hash::sha256, *snap);
        if (!valid_cv) return false;
        auto auth3 = make_auth();
        if (!auth3 || !auth3->certificate_with(cert_msg, spki_verifier)) return false;
        if (!auth3->certificate_verify(*valid_cv, offered)) return false;
        auto fin_res = auth3->server_finished(dummy_fin);
        return !fin_res && fin_res.error() == tls::ClientAuthError::invalid_finished;
    }

    auto run_kdl_relay_spki_loopback(
        TempDir const& tmp,
        std::span<std::uint8_t const> cert_pem_bytes,
        m::ListenerConfig const& host_cfg,
        tls::ServerCredential const& credential,
        dns::LocalSnapshotSource& snapshots) -> int {
        auto bundle = tls::parse_trust_bundle(
            std::string_view(reinterpret_cast<char const*>(cert_pem_bytes.data()), cert_pem_bytes.size()));
        if (!bundle || bundle->empty()) return 59;
        auto extracted = tls::extract_certificate_spki_der(bundle->front());
        if (!extracted) return 60;
        auto good_pem = encode_spki_pem(*extracted);
        constexpr std::string_view kOtherP256B64 =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEnpvuZ73kDBsn03QAL1TuxUsrUr0lDcQ6py6Aoy18UZUzQyKwcJcPCWyBOVhLPvjUC9Xhz03DUfrJJp2mP8zAzg==";
        auto other = tls::parse_spki_public_key_der(kOtherP256B64);
        if (!other || *other == *extracted) return 61;
        auto wrong_pem = encode_spki_pem(*other);
        auto kdl_escape = [](std::string_view s) {
            std::string out;
            for (char c : s) {
                if (c == '\n') out += "\\n";
                else if (c == '\\' || c == '"') { out += '\\'; out += c; }
                else out += c;
            }
            return out;
        };
        auto make_kdl = [&](std::uint16_t port, std::string_view sni, std::string_view pem, std::string_view host = "127.0.0.1") {
            return std::format(R"(
inbounds {{ inbound "socks" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }}; }}
outbounds {{
    outbound "d" type="direct"
    outbound "mq-pin" type="masque" {{
        server host="{}" port={}
        authority "localhost"
        authentication {{ bearer-file "{}"; }}
        tls {{ server-name "{}"; remote-public-key "{}"; verify #true; }}
    }}
}}
routing {{ final "mq-pin"; }}
)", host, port, kdl_escape(tmp.bearer_file), sni, kdl_escape(pem));
        };

        // Verify cli::configure_outbounds forwards the pin and fails with pin-specific errors on invalid/conflicting inputs.
        auto base_parsed = config::parse_kdl(make_kdl(8445, "spoofed-relay.example", good_pem));
        if (!base_parsed || base_parsed->http3_datagram_outbounds.size() != 1 ||
            !base_parsed->http3_datagram_outbounds.front().config.ca_file.empty() ||
            base_parsed->http3_datagram_outbounds.front().config.remote_public_key_spki.empty())
            return 62;
        {
            auto bad_pin_cfg = *base_parsed;
            bad_pin_cfg.http3_datagram_outbounds.front().config.remote_public_key_spki = {0x30, 0x02, 0x05, 0x00};
            auto s1 = relay::Server::create_routing_only();
            if (!s1) return 63;
            auto r1 = cli::configure_outbounds(**s1, bad_pin_cfg, {});
            if (r1 || !r1.error().contains("invalid HTTP/3 remote-public-key")) return 63;

            auto bad_ca_cfg = *base_parsed;
            bad_ca_cfg.http3_datagram_outbounds.front().config.ca_file = tmp.cert_file;
            auto s2 = relay::Server::create_routing_only();
            if (!s2) return 64;
            auto r2 = cli::configure_outbounds(**s2, bad_ca_cfg, {});
            if (r2 || !r2.error().contains("cannot be combined with ca-file")) return 64;

            auto bad_ech_cfg = *base_parsed;
            bad_ech_cfg.http3_datagram_outbounds.front().config.ech.query_server_name = "ech.example";
            auto s3 = relay::Server::create_routing_only();
            if (!s3) return 65;
            auto r3 = cli::configure_outbounds(**s3, bad_ech_cfg, {});
            if (r3 || !r3.error().contains("cannot be combined with ECH")) return 65;
        }

        // End-to-end KDL -> cli::configure_outbounds -> relay::Server::open_packet_tunnel loopback:
        // matching pin succeeds with spoofed SNI and no CA; wrong pin fails closed before deadline.
        for (bool expect_connect : {true, false}) {
            io::io_context rctx;
            auto accounting = relay::Server::create_routing_only();
            if (!accounting) return 66;
            m::Listener rlistener(rctx, host_cfg, &credential, {}, snapshots, nullptr, **accounting);
            auto rbound = rlistener.prepare(io::endpoint(io::ipv4_address::loopback(), 0));
            if (!rbound) return 66;
            rlistener.start();
            auto parsed = config::parse_kdl(make_kdl(
                rbound->port(),
                "spoofed-relay.example",
                expect_connect ? good_pem : wrong_pem,
                expect_connect ? "fallback.test" : "rejected.test"));
            if (!parsed) { rlistener.stop(); rctx.restart(); rctx.run(); return 67; }
            auto srv = relay::Server::create_shared(rctx);
            if (!srv || !cli::configure_outbounds(**srv, *parsed, {}) ||
                !(*srv)->prepare_routing(1) || !(*srv)->activate_context()) {
                rlistener.stop();
                if (srv) (*srv)->stop();
                rctx.restart();
                rctx.run();
                return 68;
            }
            bool done = false, ok = false;
            auto dial_task = [&]() -> capy::task<> {
                struct StopL { m::Listener& l; ~StopL() { l.stop(); } } stop_l{rlistener};
                auto quota = (*srv)->acquire_session();
                if (!quota) { done = true; co_return; }
                // The first address is unreachable for the good pin. A bad pin on the
                // live address must fail before trying the unreachable second address.
                relay::LocalDnsState local{snapshots};
                relay::Session session(rctx);
                (*srv)->attach_session(session, std::move(*quota));
                session.local_dns = &local;
                auto tunnel = (*srv)->open_packet_tunnel(session, 2);
                if (!tunnel) { session.close(); done = true; co_return; }
                net::ProxyAddress target{net::ProxyAddressFamily::ipv4, {127, 0, 0, 1}, 4, rbound->port()};
                auto deadline = Clock::now() + std::chrono::seconds(4);
                auto res = co_await tunnel->connect_until(target, deadline);
                ok = expect_connect
                    ? (res == relay::PacketConnectResult::connected)
                    : (res == relay::PacketConnectResult::failed && Clock::now() < deadline - std::chrono::seconds(1));
                tunnel->cancel();
                tunnel.reset();
                session.close();
                done = true;
            };
            std::stop_source rstop;
            capy::run_async(rctx.get_executor(), rstop.get_token())(dial_task());
            rctx.run_for(std::chrono::seconds(6));
            bool timed_out = !done;
            rstop.request_stop();
            rlistener.stop();
            (*srv)->stop();
            rctx.restart();
            rctx.run();
            if (timed_out || !ok) return expect_connect ? 69 : 70;
        }
        return 0;
    }

    auto run_ed25519_safari_loopback(
        TempDir const& tmp,
        m::ListenerConfig const& host_cfg,
        dns::LocalSnapshotSource& snapshots) -> int {
        auto ed_cred = tls::ServerCredential::generate_ed25519();
        if (!ed_cred) return 48;
        auto ed_spki = tls::extract_certificate_spki_der(ed_cred->certificate());
        if (!ed_spki) return 49;
        io::io_context ed_ctx;
        io::udp_socket echo_sock(ed_ctx);
        auto ep4 = io::endpoint(io::ipv4_address::loopback(), 0);
        if (echo_sock.open(ep4.address().family()) || echo_sock.bind(ep4)) return 50;
        auto echo_port = echo_sock.local_endpoint().port();
        auto accounting = relay::Server::create_routing_only();
        if (!accounting) return 50;
        m::Listener ed_listener(ed_ctx, host_cfg, &*ed_cred, {}, snapshots, nullptr, **accounting);
        auto ed_bound = ed_listener.prepare(ep4);
        if (!ed_bound) return 50;
        ed_listener.start();
        bool stop_echo = false, done = false;
        std::stop_source ed_stop;
        int rc = 0;
        auto echo_loop = [&]() -> capy::task<> {
            std::array<std::uint8_t, 2048> buf{};
            while (!stop_echo) {
                io::endpoint peer;
                auto [ec, n] = co_await io::timeout(
                    echo_sock.recv_from(capy::mutable_buffer(buf.data(), buf.size()), peer),
                    Clock::now() + std::chrono::seconds(5));
                if (ec || !n) co_return;
                (void)co_await echo_sock.send_to(capy::const_buffer(buf.data(), n), peer);
            }
        };
        auto client_task = [&]() -> capy::task<> {
            struct Shutdown { bool& s; io::udp_socket& u; m::Listener& l;
                ~Shutdown() { s = true; u.close(); l.stop(); } } sh{stop_echo, echo_sock, ed_listener};
            auto prof = masque_loopback::profile(
                "spoofed-ed25519.example", "", "localhost", tmp.bearer_file,
                0x001d, false, quic::TransportOptions{.enable_datagrams = true}, tls::Fingerprint::safari, {}, *ed_spki);
            if (!prof || (*prof)->http.resumption_enabled()) { rc = 51; co_return; }
            m::Client<> ed_client(ed_ctx, **prof);
            if (!ed_client.start(*ed_bound)) { rc = 52; co_return; }
            std::stop_callback sc(ed_stop.get_token(), [&]() noexcept { ed_client.request_stop(); });
            auto deadline = Clock::now() + std::chrono::seconds(5);
            auto ops = [&]() -> capy::task<capy::results<>> {
                masque_loopback::Stop stop{ed_client};
                auto stream = co_await masque_loopback::open_udp(ed_client, echo_port, deadline);
                if (!stream || ed_client.connect_status() != 200) {
                    rc = 53; co_return capy::results<>{};
                }
                std::string_view msg = "hello-masque-ed25519-safari";
                if (ed_client.send_udp_stream(*stream, as_u8(msg)) != m::UdpWrite::sent) { rc = 54; co_return capy::results<>{}; }
                auto rx = co_await ed_client.receive_udp_stream(*stream, deadline);
                if (!rx || std::string_view(reinterpret_cast<char const*>(rx->data()), rx->size()) != msg) {
                    rc = 55; co_return capy::results<>{};
                }
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(ed_client.run(), ops());
            ed_client.finish();
            done = true;
        };
        capy::run_async(ed_ctx.get_executor(), ed_stop.get_token())(echo_loop());
        capy::run_async(ed_ctx.get_executor(), ed_stop.get_token())(client_task());
        ed_ctx.run_for(std::chrono::seconds(6));
        bool timed_out = !done;
        ed_stop.request_stop();
        stop_echo = true;
        echo_sock.close();
        ed_listener.stop();
        ed_ctx.restart();
        ed_ctx.run();
        return (timed_out || rc != 0) ? (rc ? rc : 58) : 0;
    }

    auto run_spki_pin_loopback_checks(
        io::io_context& ctx,
        io::endpoint const& bound,
        std::uint16_t echo_port,
        TempDir const& tmp,
        std::span<std::uint8_t const> cert_pem_bytes,
        tls::ServerCredential const& credential,
        std::stop_token stop_tok) -> capy::task<int> {
        auto bundle = tls::parse_trust_bundle(
            std::string_view(reinterpret_cast<char const*>(cert_pem_bytes.data()), cert_pem_bytes.size()));
        if (!bundle || bundle->empty()) co_return 29;
        auto extracted_spki = tls::extract_certificate_spki_der(bundle->front());
        if (!extracted_spki) co_return 30;
        auto pem_spki = encode_spki_pem(*extracted_spki);
        auto server_spki = tls::parse_spki_public_key_der(pem_spki);
        if (!server_spki || *server_spki != *extracted_spki) co_return 30;
        constexpr std::string_view kOtherP256B64 =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEnpvuZ73kDBsn03QAL1TuxUsrUr0lDcQ6py6Aoy18UZUzQyKwcJcPCWyBOVhLPvjUC9Xhz03DUfrJJp2mP8zAzg==";
        auto other_spki = tls::parse_spki_public_key_der(kOtherP256B64);
        if (!other_spki || *other_spki == *server_spki) co_return 31;
        if (!verify_certverify_still_enforced(bundle->front(), *server_spki, credential)) co_return 43;

        // API fail-closed checks + direct tls_client() ticket-recovery suppression proof.
        quic::EchConfig probe_ech{1, 64, 1, {}, "public.example", {1}};
        probe_ech.public_key[0] = 9;
        {
            std::array<std::array<std::uint8_t, 32>, 1> fake_pin{};
            std::array<std::uint8_t, 4> bad_der{0x30, 0x02, 0x05, 0x00};
            auto r1 = masque_loopback::profile("localhost", tmp.cert_file, "localhost", tmp.bearer_file,
                0x001d, false, quic::TransportOptions{.enable_datagrams = true}, tls::Fingerprint::chrome, {}, *server_spki);
            if (r1 || !r1.error().contains("cannot be combined with ca-file")) co_return 32;
            auto r2 = masque_loopback::profile("localhost", "", "localhost", tmp.bearer_file,
                0x001d, false, quic::TransportOptions{.enable_datagrams = true}, tls::Fingerprint::chrome, fake_pin, *server_spki);
            if (r2 || !r2.error().contains("cannot be combined with certificate-sha256")) co_return 33;
            auto r3 = masque_loopback::profile("localhost", "", "localhost", tmp.bearer_file,
                0x001d, false, quic::TransportOptions{.enable_datagrams = true}, tls::Fingerprint::chrome, {}, bad_der);
            if (r3 || !r3.error().contains("invalid HTTP/3 remote-public-key")) co_return 34;
            auto unpinned = masque_loopback::profile("localhost", tmp.cert_file, "localhost", tmp.bearer_file,
                0x001d, false, quic::TransportOptions{.enable_datagrams = true}, tls::Fingerprint::chrome);
            if (!unpinned || (*unpinned)->http.resumption_enabled() != quic::http3_ticket_recovery) co_return 47;
            auto unpinned_tls = (*unpinned)->http.tls_client(bound, nullptr);
            if (!unpinned_tls || (*unpinned_tls)->enable_ech(probe_ech) != !quic::http3_ticket_recovery) co_return 47;
        }

        // 1. Self-signed P-256 cert + mismatched SNI ("spoofed.example") + NO CA trust SUCCEEDS when SPKI matches.
        if (stop_tok.stop_requested()) co_return 44;
        {
            auto deadline = Clock::now() + std::chrono::seconds(5);
            auto prof = masque_loopback::profile(
                "spoofed.example", "", "localhost", tmp.bearer_file,
                0x001d, false, quic::TransportOptions{.enable_datagrams = true}, tls::Fingerprint::chrome, {}, *server_spki);
            if (!prof || (*prof)->http.resumption_enabled()) co_return 35;
            auto pinned_tls = (*prof)->http.tls_client(bound, nullptr);
            if (!pinned_tls || !(*pinned_tls)->enable_ech(probe_ech)) co_return 46;
            auto ech_client = (*prof)->http.tls_client(bound, &probe_ech);
            if (ech_client || !ech_client.error().contains("cannot be combined with ECH")) co_return 45;
            m::Client<> client(ctx, **prof);
            if (!client.start(bound)) co_return 36;
            std::stop_callback sc(stop_tok, [&]() noexcept { client.request_stop(); });
            int step_err = 0;
            auto ops = [&]() -> capy::task<capy::results<>> {
                masque_loopback::Stop stop{client};
                auto stream = co_await masque_loopback::open_udp(client, echo_port, deadline);
                if (!stream || client.connect_status() != 200) {
                    step_err = 37;
                    co_return capy::results<>{};
                }
                std::string_view msg = "hello-masque-spki-pin";
                if (client.send_udp_stream(*stream, as_u8(msg)) != m::UdpWrite::sent) { step_err = 38; co_return capy::results<>{}; }
                auto rx = co_await client.receive_udp_stream(*stream, deadline);
                if (!rx || std::string_view(reinterpret_cast<char const*>(rx->data()), rx->size()) != msg) {
                    step_err = 39;
                    co_return capy::results<>{};
                }
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(client.run(), ops());
            client.finish();
            if (step_err != 0) co_return step_err;
            if (stop_tok.stop_requested()) co_return 44;
        }

        // 2. Identical SNI and fingerprint pinned to a different SPKI key actively FAILS CLOSED before deadline.
        {
            auto prof = masque_loopback::profile(
                "spoofed.example", "", "localhost", tmp.bearer_file,
                0x001d, false, quic::TransportOptions{.enable_datagrams = true}, tls::Fingerprint::chrome, {}, *other_spki);
            if (!prof) co_return 40;
            m::Client<> bad_pin_client(ctx, **prof);
            if (!bad_pin_client.start(bound)) co_return 41;
            std::stop_callback sc(stop_tok, [&]() noexcept { bad_pin_client.request_stop(); });
            int step_err = 0;
            auto wrong_deadline = Clock::now() + std::chrono::seconds(4);
            auto ops = [&]() -> capy::task<capy::results<>> {
                masque_loopback::Stop stop{bad_pin_client};
                if (co_await masque_loopback::open_udp(bad_pin_client, echo_port, wrong_deadline) ||
                    bad_pin_client.connect_status() != 0 ||
                    Clock::now() >= wrong_deadline - std::chrono::seconds(1)) {
                    step_err = 42;
                }
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(bad_pin_client.run(), ops());
            bad_pin_client.finish();
            if (step_err != 0) co_return step_err;
            if (stop_tok.stop_requested()) co_return 44;
        }

        co_return 0;
    }
}
