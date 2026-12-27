#pragma once

namespace {
    struct DeadlineHooks {
        std::optional<tuic::IncomingUdpPacket> udp;
        auto changed() noexcept -> void {} auto authenticated(std::size_t) -> void {}
        auto connect_stream(tuic::StreamHandle, tuic::TargetAddress const&) -> void {}
        auto udp_packet(tuic::IncomingUdpPacket packet) -> void { udp = std::move(packet); }
        auto udp_dissociate(std::uint16_t) -> void {}
        auto transport_closed() noexcept -> void {}
        auto add_connection_id(ngtcp2::ngtcp2_cid const&, ngtcp2::ngtcp2_stateless_reset_token const&) noexcept -> int { return 0; }
        auto remove_connection_id(ngtcp2::ngtcp2_cid const&) noexcept -> int { return 0; }
    };

    auto test_tuic_auth_deadline_on_receive(TempDir const& tmp) -> int {
        auto cert_p = (tmp.dir / "m1_cert.pem").string(), key_p = (tmp.dir / "m1_key.pem").string();
        auto cmd = std::format(
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
            "-keyout '{}' -out '{}' -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -days 1 >/dev/null 2>&1",
            key_p, cert_p);
        if (std::system(cmd.c_str()) != 0) return 70;
        auto read_all = [](std::string const& p) { std::ifstream f(p, std::ios::binary); return ::crypto::Bytes(std::istreambuf_iterator<char>(f), {}); };
        auto cert = read_all(cert_p), key = read_all(key_p);
        auto cred = tls::ServerCredential::create_file_contents(cert, key);
        ::crypto::cleanse(key);
        if (!cred) return 71;
        auto uuid = tuic::parse_uuid("b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f");
        if (!uuid) return 72;
        std::array<tuic::UserCredential, 1> users{tuic::UserCredential{*uuid, "test-secret-pass", "u1"}};
        auto prof = tuic::ClientProfile::load("localhost", cert_p, tmp.uuid, tmp.pass, 0x001d, false, {}, tls::Fingerprint::native);
        if (!prof) return 73;

        auto run_case = [&](std::chrono::milliseconds delay_before_auth, bool expect_ok, bool test_zero_resets = false) -> int {
            io::endpoint const srv_ep{io::ipv4_address::loopback(), 8443}, cli_ep{io::ipv4_address::loopback(), 44444};
            auto c_tls = (*prof)->tls_client(srv_ep); if (!c_tls) return 74;
            quic::TlsServer s_tls(*cred, "h3");
            DeadlineHooks c_hooks, s_hooks;
            using CApp = tuic::Application<tuic::ClientProfile::Tls, DeadlineHooks, 64, 262144>;
            using SApp = tuic::Application<quic::TlsServer, DeadlineHooks>;
            quic::NativeTransportMemory<> c_mem(2 * 1024 * 1024), s_mem(2 * 1024 * 1024);
            CApp c_app(**c_tls, c_hooks, *uuid, "test-secret-pass");
            SApp s_app(s_tls, s_hooks, users);
            quic::DatagramSession<tuic::ClientProfile::Tls, CApp> c_sess(**c_tls, c_app, cli_ep);
            quic::DatagramSession<quic::TlsServer, SApp> s_sess(s_tls, s_app, srv_ep);
            struct SessCleanup { decltype(c_sess)& c; decltype(s_sess)& s; ~SessCleanup() { c.request_stop(); c.stop(); c.drain(); s.request_stop(); s.stop(); s.drain(); } } cleanup{c_sess, s_sess};
            ngtcp2::ngtcp2_settings cst{}, sst{}; ngtcp2::ngtcp2_transport_params cpm{}, spm{};
            tuic::apply_tuic_quic_config({}, 16, CApp::stream_window, cst, cpm, false); tuic::apply_tuic_quic_config({}, 16, SApp::stream_window, sst, spm, true);
            std::array<std::uint8_t, 8> csc{1,2,3,4,5,6,7,8}, ssc{9,10,11,12,13,14,15,16}, init_dc{21,22,23,24,25,26,27,28};
            ngtcp2::ngtcp2_cid c_scid{}, c_dcid{}, s_scid{};
            ngtcp2::ngtcp2_cid_init(&c_scid, csc.data(), csc.size()); ngtcp2::ngtcp2_cid_init(&c_dcid, init_dc.data(), init_dc.size()); ngtcp2::ngtcp2_cid_init(&s_scid, ssc.data(), ssc.size());
            auto const t0 = net::DatagramClock::now();
            auto const t0_ns = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t0.time_since_epoch()).count());
            spm.original_dcid = c_dcid; spm.original_dcid_present = 1;
            if (c_sess.start(false, c_dcid, c_scid, srv_ep, cst, cpm, c_mem.transport(), t0) || s_sess.start(true, c_scid, s_scid, cli_ep, sst, spm, s_mem.transport(), t0)) return 75;
            s_app.set_auth_timeout(std::chrono::milliseconds(100), t0_ns, std::chrono::milliseconds(100));
            std::array<std::uint8_t, 1500> buf{};
            auto drain_out = [&](auto& sess, auto t) {
                std::vector<std::vector<std::uint8_t>> pkts;
                for (int k = 0; k < 16; ++k) {
                    auto out = sess.output(buf, t); if (!out || !*out) break;
                    pkts.emplace_back(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>((*out)->size));
                    (void)sess.transmitted((*out)->token, t);
                }
                return pkts;
            };
            std::vector<std::vector<std::uint8_t>> held_auth;
            for (int round = 0; round < 8 && held_auth.empty(); ++round) {
                for (auto const& p : drain_out(c_sess, t0)) if (!s_sess.receive(cli_ep, p, t0)) return 77;
                for (auto const& p : drain_out(s_sess, t0)) if (!c_sess.receive(srv_ep, p, t0)) return 78;
                if (c_app.authenticated()) {
                    held_auth = drain_out(c_sess, t0);
                    auto more = drain_out(c_sess, t0 + std::chrono::milliseconds(5));
                    held_auth.insert(held_auth.end(), more.begin(), more.end());
                }
            }
            if (held_auth.empty() || s_app.authenticated() || s_app.auth_failed()) return 79;
            tuic::TargetAddress dst{tuic::AddressType::ipv4, {}, {127, 0, 0, 1}, 53};
            auto uni_left = [&] { return ngtcp2_abi::ngtcp2_conn_get_streams_uni_left2(c_sess.transport().native()); };
            // P4A-M12: Pre-auth zero-length RESET_STREAM on fresh peer-initiated bidi streams
            // must not strand MAX_STREAMS_BIDI credit after auth, nor on repeated post-auth resets.
            if (test_zero_resets) {
                // Local handshake completion alone cannot lift the early
                // stream budget. The server has not received Authenticate.
                auto const before = uni_left();
                std::vector<std::uint8_t> early(1501, 0x5a);
                if (!c_app.send_udp(7, dst, early, true) || before - uni_left() != 2) return 100;
                for (int r = 0; r < 4; ++r) {
                    std::int64_t sid = -1;
                    if (ngtcp2::ngtcp2_conn_open_bidi_stream(c_sess.transport().native(), &sid, nullptr) != 0) return 82;
                    if (ngtcp2::ngtcp2_conn_shutdown_stream_write(c_sess.transport().native(), 0, sid, 0) != 0) return 82;
                }
                for (auto const& p : drain_out(c_sess, t0 + std::chrono::milliseconds(10)))
                    if (!s_sess.receive(cli_ep, p, t0 + std::chrono::milliseconds(10))) return 82;
            }
            // Deliver valid Authenticate packet directly to receive() at t0 + delay WITHOUT calling expire().
            auto const t_rx = t0 + delay_before_auth;
            bool rx_failed = false;
            for (auto const& p : held_auth) if (!s_sess.receive(cli_ep, p, t_rx)) { rx_failed = true; break; }
            if (!expect_ok) return (rx_failed && !s_app.authenticated() && s_app.auth_failed()) ? 0 : 81;
            if (rx_failed || !s_app.authenticated() || s_app.auth_failed()) return 80;
            if (test_zero_resets) {
                auto t = t_rx;
                auto pump = [&](int rounds) {
                    for (int k = 0; k < rounds; ++k) {
                        t += std::chrono::milliseconds(5);
                        for (auto const& p : drain_out(s_sess, t)) (void)c_sess.receive(srv_ep, p, t);
                        for (auto const& p : drain_out(c_sess, t)) (void)s_sess.receive(cli_ep, p, t);
                    }
                };
                pump(4);
                // Open & zero-length-reset 24 more bidi streams (> Streams=16!) to verify credit never strands.
                for (int r = 0; r < 24; ++r) {
                    std::int64_t sid = -1;
                    if (ngtcp2::ngtcp2_conn_open_bidi_stream(c_sess.transport().native(), &sid, nullptr) != 0) return 83;
                    if (ngtcp2::ngtcp2_conn_shutdown_stream_write(c_sess.transport().native(), 0, sid, 0) != 0) return 83;
                    pump(3);
                }
                if (ngtcp2_abi::ngtcp2_conn_get_streams_bidi_left2(c_sess.transport().native()) < 16) return 84;
                if (!s_hooks.udp || !s_hooks.udp->over_stream || s_hooks.udp->payload != std::vector<std::uint8_t>(1501, 0x5a)) return 101;
                auto const header = 10 + *tuic::encoded_address_size(dst);
                for (auto size : std::array<std::size_t, 4>{8192 - header, 8193 - header, 32768, 65535}) {
                    std::vector<std::uint8_t> payload(size, 0x7f);
                    s_hooks.udp.reset();
                    auto const before = uni_left();
                    if (!c_app.send_udp(8, dst, payload, true) ||
                        before - uni_left() != (size + 8192 - header - 1) / (8192 - header)) return 102;
                    for (int k = 0; k < 200 && !s_hooks.udp; ++k) pump(1);
                    if (!s_hooks.udp || !s_hooks.udp->over_stream || s_hooks.udp->payload != payload) return 103;
                }
                // A peer can also send one full TUIC packet, including its
                // header, across several MAX_STREAM_DATA updates.
                tuic::TargetAddress longest{tuic::AddressType::domain, std::string(255, 'a'), {}, 53};
                std::vector<std::uint8_t> large(65535, 0x33);
                auto whole = tuic::encode_packet(8, 40, 1, 0, longest, large);
                s_hooks.udp.reset();
                if (!whole || whole->size() <= SApp::rx_buffer_capacity || !c_app.open_uni_write(*whole)) return 104;
                for (int k = 0; k < 200 && !s_hooks.udp; ++k) pump(1);
                if (!s_hooks.udp || !s_hooks.udp->over_stream || s_hooks.udp->destination != longest || s_hooks.udp->payload != large) return 105;
                // At the application boundary, dissociation removes only its
                // own fragments. The remaining deadline fires without traffic.
                auto const now = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t.time_since_epoch()).count());
                auto first = tuic::encode_packet(7, 42, 2, 0, dst, {});
                auto second = tuic::encode_packet(8, 42, 2, 0, dst, {});
                c_app.time(now);
                if (!first || !second || c_app.datagram(c_sess.transport(), *first) ||
                    c_app.next_expiry() != t + std::chrono::seconds(5)) return 85;
                constexpr std::uint64_t tick = 1'000'000;
                c_app.time(now + tick);
                if (c_app.datagram(c_sess.transport(), *second)) return 86;
                (void)c_app.send_dissociate(7);
                if (c_app.next_expiry() != t + std::chrono::milliseconds(5001)) return 87;
                if (c_app.expire(now + tick + tuic::defrag_entry_ttl_ns) || c_app.next_expiry()) return 88;
            }
            return 0;
        };
        if (int r = run_case(std::chrono::milliseconds(20), true, true); r) return r;
        if (int r = run_case(std::chrono::milliseconds(250), false, false); r) return r;
        return 0;
    }
}
