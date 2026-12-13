#pragma once

namespace ovpn_r2_proto_tests {
    inline auto check(bool ok, std::string_view msg) -> void {
        if (!ok) {
            std::cerr << "FAIL [r2-proto]: " << msg << '\n';
            std::exit(1);
        }
    }

    inline auto test_openvpn_control_r2() -> void {
        using namespace openvpn;
        // R2 M-1: ControlChannel must not mutate epoch on SOFT_RESET_V1 when allow_new_soft_reset == false,
        // and must reject a second peer soft-reset with a different key_id while one is already active.
        ControlChannel srv(0x1111, true), cli(0x2222, false);
        check(srv.on_packet(cli.begin_client_reset(100), 100, false).has_value(), "R2 M-1 init reset");
        check(cli.on_packet(srv.make_server_reset(100), 100, false).has_value(), "R2 M-1 srv reset");

        ControlPacket wrong_phase_sr{
            .opcode = Opcode::control_soft_reset_v1, .key_id = 1,
            .session_id = 0x2222, .remote_session_id = 0x1111, .packet_id = 0};
        check(!srv.on_packet(wrong_phase_sr, 110, false).has_value(), "R2 M-1 wrong-phase soft-reset rejected");
        check(srv.key_id() == 0 && !srv.soft_reset_in_progress() && !srv.consume_peer_soft_reset().has_value(),
              "R2 M-1 epoch untouched when allow_new_soft_reset=false");

        // Now allow soft-reset -> transitions to key_id 1; a second soft-reset for key_id 2 must be rejected.
        check(srv.on_packet(wrong_phase_sr, 120, true).has_value(), "R2 M-1 valid soft-reset accepted");
        check(srv.key_id() == 1 && srv.soft_reset_in_progress() && srv.consume_peer_soft_reset() == 1,
              "R2 M-1 valid soft-reset sets key_id=1");
        ControlPacket second_sr{
            .opcode = Opcode::control_soft_reset_v1, .key_id = 2,
            .session_id = 0x2222, .remote_session_id = 0x1111, .packet_id = 0};
        check(!srv.on_packet(second_sr, 130, true).has_value(), "R2 M-1 concurrent second soft-reset rejected");
        check(srv.key_id() == 1 && srv.soft_reset_in_progress(), "R2 M-1 epoch stays key_id=1");

        // R2 M-2: available_tx_bytes() tracks send-window backpressure and frees as ACKs arrive.
        ControlChannel tx(0x3333, false), rx(0x4444, true);
        check(rx.on_packet(tx.begin_client_reset(100), 100, false).has_value(), "R2 M-2 reset");
        auto srst = rx.make_server_reset(100);
        check(tx.on_packet(srst, 100, false).has_value(), "R2 M-2 ack reset");
        auto init_avail = tx.available_tx_bytes();
        check(init_avail >= 64000u, "R2 M-2 full send window available");
        std::vector<std::uint8_t> big(init_avail, 0xAB);
        auto pkts = tx.enqueue_tls_bytes(big, 110);
        check(pkts.size() == 64u && tx.available_tx_bytes() == 0u, "R2 M-2 full window saturates available_tx_bytes");
        // ACK first 4 packets -> frees 4000 bytes!
        ControlPacket ack_pkt{
            .opcode = Opcode::ack_v1, .key_id = 0, .session_id = 0x4444,
            .acks = {*pkts[0].packet_id, *pkts[1].packet_id, *pkts[2].packet_id, *pkts[3].packet_id},
            .remote_session_id = 0x3333};
        check(tx.on_packet(ack_pkt, 120, false).has_value() && tx.available_tx_bytes() == 4000u,
              "R2 M-2 ACKs reopen reliable send window");
        auto more = tx.enqueue_tls_bytes(std::vector<std::uint8_t>(2500, 0xCD), 125);
        check(more.size() == 3u && tx.available_tx_bytes() == 1000u, "R2 M-2 resumed flight emits remaining chunks");
    }

    inline auto test_openconnect_dtls_r2() -> void {
        using namespace openconnect;
        // R2 M-8: Cipher suite advertisement, strict parsing, and wire validation.
        auto hdrs = build_cstp_connect_headers("gw.example", "tok", 1400, "001122", "AnyConnect", true);
        check(hdrs.contains("X-DTLS12-CipherSuite: ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-GCM-SHA256\r\n"),
              "R2 M-8 advertises exact supported DTLS 1.2 cipher suite list");
        check(!hdrs.contains("ECDHE-ECDSA") && !hdrs.contains("PSK-AES"),
              "R2 M-8 omits unsupported ECDSA/PSK cipher suites");
        check(parse_dtls_cipher_name("ECDHE-RSA-AES256-GCM-SHA384") == DtlsCipher::aes_256_gcm &&
              parse_dtls_cipher_name("ECDHE-RSA-AES128-GCM-SHA256") == DtlsCipher::aes_128_gcm &&
              parse_dtls_cipher_name("ECDHE-RSA-CHACHA20-POLY1305") == DtlsCipher::chacha20_poly1305 &&
              parse_dtls_cipher_name("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384") == DtlsCipher::aes_256_gcm &&
              !parse_dtls_cipher_name("").has_value() &&
              !parse_dtls_cipher_name("AES256-CBC").has_value() &&
              !parse_dtls_cipher_name("ECDHE-ECDSA-AES256-GCM-SHA384").has_value() &&
              !parse_dtls_cipher_name("PSK-AES256-GCM-SHA384").has_value(),
              "R2 M-8 parse_dtls_cipher_name rejects unknown/unsupported suites");
        auto bad_suite_hdr = parse_cstp_connect_headers(
            "HTTP/1.1 200 OK\r\nX-DTLS-Session-ID: 11223344\r\nX-DTLS12-CipherSuite: AES256-CBC\r\n\r\n");
        check(bad_suite_hdr && bad_suite_hdr->dtls_version == DtlsVersion::none,
              "R2 M-8 unsupported negotiated cipher disables DTLS");

        std::array<std::uint8_t, 48> master{};
        check(crypto::random_bytes(master).has_value(), "R2 DTLS master rng");
        std::vector<std::uint8_t> sid{0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4};

        // R2 M-6 + M-7 + M-8:
        // 1) Plaintext ServerHello alone MUST NOT clear client_hello_acked();
        // 2) Spoofed plaintext ServerHello does NOT poison real ServerHello+CCS+Finished;
        // 3) Bad ServerHello cipher suite ID & wrong DTLS record version rejected;
        // 4) Server transactional rollback on bad trailing record after ClientHello and after CCS;
        // 5) Server retransmits flight on duplicate ClientHello; Client retransmits final flight on duplicate Server Finished;
        // 6) Multi-record coalesced DTLS application datagram decodes ALL frames & rolls back replay on bad trailing record!
        DtlsTransport cli, srv;
        check(cli.init({DtlsVersion::dtls1_2, DtlsCipher::aes_256_gcm, false, sid, master, 1400}).has_value() &&
              srv.init({DtlsVersion::dtls1_2, DtlsCipher::aes_256_gcm, true, sid, master, 1400}).has_value(), "R2 DTLS init");
        auto ch = cli.build_client_hello();
        check(ch.has_value() && !cli.client_hello_acked(), "R2 CH built");

        // Server transactional rollback: [ClientHello, bad trailing record] must fail and leave server idle!
        {
            std::vector<std::uint8_t> bad_ch_coal = *ch;
            std::array<std::uint8_t, 14> bad_ccs{20, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 9};
            bad_ch_coal.insert(bad_ch_coal.end(), bad_ccs.begin(), bad_ccs.end());
            check(!srv.on_handshake_datagram(bad_ch_coal).has_value() && srv.state() == DtlsState::idle,
                  "R2 M-7 server rolls back state on bad trailing handshake record");
        }
        // Wrong record version (0xfeff) rejected by server.
        {
            auto bad_ver = *ch; bad_ver[2] = 0xff;
            check(!srv.on_handshake_datagram(bad_ver).has_value() && srv.state() == DtlsState::idle,
                  "R2 M-8 server rejects non-DTLS-1.2 record version");
        }

        auto s_flight = srv.on_handshake_datagram(*ch);
        check(s_flight && s_flight->size() == 3u && srv.state() == DtlsState::server_hello_sent, "R2 server flight");
        // R3 L-2: Truncated duplicate ClientHello declaring sid_len > remaining bytes MUST fail without OOB read!
        {
            std::vector<std::uint8_t> trunc_ch(ch->begin(), ch->begin() + 13 + 12 + 35);
            std::uint16_t const hs_len = 12 + 35;
            trunc_ch[11] = static_cast<std::uint8_t>(hs_len >> 8);
            trunc_ch[12] = static_cast<std::uint8_t>(hs_len & 0xffu);
            check(!srv.on_handshake_datagram(trunc_ch).has_value() && srv.state() == DtlsState::server_hello_sent,
                  "R3 L-2 truncated duplicate ClientHello rejected safely without OOB");
        }
        // Duplicate ClientHello causes server to retransmit its flight!
        auto s_rtx = srv.on_handshake_datagram(*ch);
        check(s_rtx && s_rtx->size() == 3u && *s_rtx == *s_flight, "R2 M-6 server retransmits flight on duplicate ClientHello");

        // Mismatched cipher suite in ServerHello rejected!
        {
            auto wrong_cs = (*s_flight)[0];
            std::size_t const cs_off = 13u + 12u + 35u + sid.size();
            wrong_cs[cs_off] = 0xc0; wrong_cs[cs_off + 1] = 0x2f; // AES128 instead of AES256
            check(!cli.on_handshake_datagram(wrong_cs).has_value() && !cli.client_hello_acked(),
                  "R2 M-8 client rejects ServerHello cipher suite mismatch");
        }
        // Spoofed plaintext ServerHello alone must NOT mark client_hello_acked() and must NOT break real flight!
        {
            auto spoof_sh = (*s_flight)[0];
            spoof_sh[13 + 12 + 2] ^= 0x55; // tamper server_random
            check(cli.on_handshake_datagram(spoof_sh).has_value() && !cli.client_hello_acked() && !cli.established(),
                  "R2 M-6 plaintext ServerHello does NOT clear ClientHello retransmission");
        }
        // Now deliver real server flight -> overrides unauthenticated spoofed ServerHello and establishes!
        std::vector<std::uint8_t> real_coal;
        for (auto const& d : *s_flight) real_coal.insert(real_coal.end(), d.begin(), d.end());
        auto c_flight = cli.on_handshake_datagram(real_coal);
        check(c_flight && c_flight->size() == 2u && cli.established() && cli.client_hello_acked() && !cli.final_flight().empty(),
              "R2 M-6 client establishes after authenticated Finished and retains final flight");
        // Retransmitted Server Finished causes client to re-emit its retained final flight!
        auto c_rtx = cli.on_handshake_datagram(real_coal);
        check(c_rtx && *c_rtx == *c_flight, "R2 M-6 client retransmits final flight on duplicate Server Finished");
        // Unauthenticated plaintext ServerHello without Finished must NOT trigger retransmission!
        check(!cli.on_handshake_datagram((*s_flight)[0]).has_value(), "R2 M-6 plaintext ServerHello alone does not trigger flight retransmit");

        // Server rejects bad coalesced CCS + tampered Client Finished and stays server_hello_sent!
        {
            std::vector<std::uint8_t> bad_c = (*c_flight)[0];
            auto bad_fin = (*c_flight)[1]; bad_fin.back() ^= 0x01;
            bad_c.insert(bad_c.end(), bad_fin.begin(), bad_fin.end());
            check(!srv.on_handshake_datagram(bad_c).has_value() && srv.state() == DtlsState::server_hello_sent,
                  "R2 M-7 server rolls back on bad Client Finished");
        }
        // Deliver real client flight -> server establishes!
        std::vector<std::uint8_t> real_c;
        for (auto const& d : *c_flight) real_c.insert(real_c.end(), d.begin(), d.end());
        check(srv.on_handshake_datagram(real_c).has_value() && srv.established(), "R2 server established");

        // R2 M-7 multi-record coalesced DTLS application datagram + transactional replay rollback!
        auto r1 = srv.seal_tunnel_frame(CstpType::data, std::array<std::uint8_t, 4>{1, 2, 3, 4});
        auto r2 = srv.seal_tunnel_frame(CstpType::dpd_req, std::array<std::uint8_t, 2>{9, 8});
        auto r3 = srv.seal_tunnel_frame(CstpType::data, std::array<std::uint8_t, 3>{5, 6, 7});
        check(r1 && r2 && r3, "R2 M-7 seal 3 app records");
        // R3 L-3: Single-record open_tunnel_frame() MUST reject multi-record datagram BEFORE opening/committing replay or clearing final_flight!
        {
            std::vector<std::uint8_t> multi_app = *r1;
            multi_app.insert(multi_app.end(), r2->begin(), r2->end());
            check(!cli.open_tunnel_frame(multi_app).has_value() && !cli.final_flight().empty(),
                  "R3 L-3 open_tunnel_frame rejects multi-record datagram without clearing final_flight");
        }
        // First test rollback when record 2 in coalesced datagram is tampered: record 1 replay must NOT be consumed!
        {
            std::vector<std::uint8_t> bad_app = *r1;
            auto bad_r2 = *r2; bad_r2.back() ^= 0xff;
            bad_app.insert(bad_app.end(), bad_r2.begin(), bad_r2.end());
            check(!cli.open_tunnel_frames(bad_app).has_value(), "R2 M-7 bad trailing app record fails entire datagram");
        }
        // Now send all 3 valid records coalesced into ONE UDP datagram -> ALL 3 decoded, and final_flight cleared!
        std::vector<std::uint8_t> good_app;
        good_app.insert(good_app.end(), r1->begin(), r1->end());
        good_app.insert(good_app.end(), r2->begin(), r2->end());
        good_app.insert(good_app.end(), r3->begin(), r3->end());
        auto frames = cli.open_tunnel_frames(good_app);
        check(frames && frames->size() == 3u &&
              (*frames)[0].type == CstpType::data && (*frames)[0].payload == std::vector<std::uint8_t>({1, 2, 3, 4}) &&
              (*frames)[1].type == CstpType::dpd_req && (*frames)[1].payload == std::vector<std::uint8_t>({9, 8}) &&
              (*frames)[2].type == CstpType::data && (*frames)[2].payload == std::vector<std::uint8_t>({5, 6, 7}) &&
              cli.final_flight().empty(),
              "R2 M-7 multi-record coalesced app datagram yields all 3 frames and clears final_flight");
        // Bad record version on app record rejected!
        auto r4 = srv.seal_tunnel_frame(CstpType::keepalive, {});
        check(r4.has_value(), "R2 M-8 seal r4");
        auto bad_v4 = *r4; bad_v4[1] = 0x03; bad_v4[2] = 0x03;
        check(!cli.open_tunnel_frames(bad_v4).has_value(), "R2 M-8 app record rejects wrong DTLS version");
    }

    inline auto test_openconnect_xml_and_hotp_lock_r2() -> void {
        using namespace openconnect;
        using namespace relay::endpoints;
        // R2 M-10: Structural XML parsing ignores comments & unrelated elements, handles single quotes & attribute order.
        auto comment_decoy = parse_config_auth_response(
            "<?xml version='1.0'?>"
            "<!-- <config-auth type=\"complete\"><session-token>evil</session-token></config-auth> -->"
            "<config-auth type='auth-request' client='vpn'>"
            "<!-- <session-token>comment-tok</session-token> <client-cert-fail/> -->"
            "<other><session-token>nested-evil</session-token></other>"
            "<auth type='auth-request' id = 'main'><banner>Hello &amp; Welcome</banner></auth>"
            "<opaque><tunnel-group>corp</tunnel-group></opaque>"
            "</config-auth>");
        check(comment_decoy && !comment_decoy->authenticated && comment_decoy->needs_auth_reply &&
              !comment_decoy->cert_auth_accepted && comment_decoy->cookie.empty() &&
              comment_decoy->banner == "Hello & Welcome" &&
              comment_decoy->opaque == "<tunnel-group>corp</tunnel-group>",
              "R2 M-10 structural XML ignores comments/nested decoys and handles single-quoted/reordered attrs");

        auto single_q_ok = parse_config_auth_response(
            "<config-auth type = 'complete' client='vpn'><!-- <client-cert-fail/> --><session-token>real-tok-9</session-token></config-auth>");
        check(single_q_ok && single_q_ok->authenticated && single_q_ok->cert_auth_accepted && single_q_ok->cookie == "real-tok-9",
              "R2 M-10 single-quoted type='complete' ignores commented client-cert-fail");

        check(!parse_config_auth_response("<config-auth><session-token>unclosed").has_value(),
              "R2 M-10 rejects unclosed XML");
        check(!parse_config_auth_response("<!-- <config-auth/> --><not-config-auth><session-token>x</session-token></not-config-auth>").has_value(),
              "R2 M-10 rejects wrong root element");

        // R2 M-10: Form requesting BOTH password AND answer emits BOTH fields!
        auto dual_hints = analyze_auth_form(
            "<config-auth><form><input type='password' name='password'/><input type='text' name='answer'/></form></config-auth>");
        check(dual_hints.has_password && dual_hints.has_answer && !dual_hints.has_secondary_password,
              "R2 M-10 detect dual password+answer form");
        AuthRequest req{.username = "alice", .password = "my-pw", .group = "eng", .opaque = "op"};
        auto dual_xml = build_otp_http_auth_request("gw.example", req, "123456", dual_hints);
        check(dual_xml.contains("<password>my-pw</password>") && dual_xml.contains("<answer>123456</answer>"),
              "R2 M-10 dual password+answer form emits BOTH <password> and <answer>");

        // R3 M-6: Structural XML OTP hints strictly scoped to active <form> (ignore <opaque>, outside <form>, malformed).
        {
            auto opaque_decoy = analyze_auth_form(
                "<config-auth type='auth-request'>"
                "<opaque><input name='secondary_password'/><input name='answer'/><message>Enter OTP token</message>"
                "<form><input name='answer'/></form></opaque>"
                "<input name='secondary_password'/><secondary_password/>"
                "<other><message>Enter passcode</message><form><input name='answer'/></form></other>"
                "<auth id='error'><message>Invalid OTP token</message></auth>"
                "<auth id='main'><form><input type='password' name='password'/></form></auth>"
                "</config-auth>");
            check(opaque_decoy.has_password && !opaque_decoy.has_secondary_password &&
                  !opaque_decoy.has_answer && !opaque_decoy.looks_like_otp_prompt,
                  "R3 M-6 ignore inputs/forms/messages in opaque, other, error auth, and outside form");

            auto auth_msg = analyze_auth_form(
                "<config-auth><opaque><input name='answer'/></opaque>"
                "<auth id='main'><message>Enter your passcode</message>"
                "<form><input type='password' name='password'/></form></auth></config-auth>");
            check(auth_msg.has_password && !auth_msg.has_answer && auth_msg.looks_like_otp_prompt,
                  "R3 M-6 accept message inside active auth scope containing form");

            auto root_msg_vs_auth_form = analyze_auth_form(
                "<config-auth><message>Hardware token supported</message>"
                "<auth id='main'><form><input type='password' name='password'/></form></auth></config-auth>");
            check(root_msg_vs_auth_form.has_password && !root_msg_vs_auth_form.looks_like_otp_prompt,
                  "R3 M-6 root message ignored when active form lives inside <auth>");

            auto no_form = analyze_auth_form(
                "<config-auth><auth id='main'><message>Enter OTP token</message></auth></config-auth>");
            check(!no_form.has_password && !no_form.has_secondary_password && !no_form.has_answer && !no_form.looks_like_otp_prompt,
                  "R3 M-6 no active <form> produces empty hints");

            auto bad_xml = analyze_auth_form(
                "<config-auth><form><input name='answer'/></config-auth>");
            check(!bad_xml.has_answer && !bad_xml.looks_like_otp_prompt,
                  "R3 M-6 malformed mismatched XML returns empty hints");
        }

        // R3 M-5: Non-blocking HOTP file lock returns nullopt immediately when contended and succeeds on release.
        {
            auto tmp_nb = std::filesystem::canonical(std::filesystem::temp_directory_path()) /
                          ("nexus-hotp-nb-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
            std::filesystem::create_directories(tmp_nb);
            struct CleanNb { std::filesystem::path d; ~CleanNb() { std::error_code ec; std::filesystem::remove_all(d, ec); } } clean_nb{tmp_nb};
            auto cpath_nb = hotp_counter_file_path((tmp_nb / "nb.sec").string());
            auto lpath_nb = cpath_nb + ".lock";
            auto held = rulefile::acquire_exclusive_file_lock(lpath_nb);
            check(held.has_value(), "R3 M-5 acquire initial lock");
            auto t0 = std::chrono::steady_clock::now();
            auto nb_try = rulefile::try_acquire_exclusive_file_lock(lpath_nb);
            auto dt_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
            check(nb_try.has_value() && !nb_try->has_value() && dt_ms < 200,
                  "R3 M-5 try_acquire_exclusive_file_lock returns nullopt immediately under contention");
            std::uint64_t ctr_nb = 7;
            auto ctr_try = try_next_hotp_counter(ctr_nb, cpath_nb);
            check(ctr_try.has_value() && !ctr_try->has_value() && ctr_nb == 7,
                  "R3 M-5 try_next_hotp_counter returns nullopt without advancing counter while locked");
            held = std::unexpected("released");
            auto ctr_ok = try_next_hotp_counter(ctr_nb, cpath_nb);
            check(ctr_ok.has_value() && ctr_ok->has_value() && **ctr_ok == 7 && ctr_nb == 8,
                  "R3 M-5 try_next_hotp_counter succeeds immediately once lock is released");
            auto reloaded = load_hotp_counter(cpath_nb);
            check(reloaded && *reloaded == 8u, "R3 M-4/M-5 replaced counter file readable as private file");
        }

        // R2 M-9: Concurrent file-locked HOTP counter allocation across separate profiles/threads produces zero duplicates!
        auto tmp_dir = std::filesystem::canonical(std::filesystem::temp_directory_path()) /
                       ("nexus-hotp-lock-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(tmp_dir);
        struct Clean { std::filesystem::path d; ~Clean() { std::error_code ec; std::filesystem::remove_all(d, ec); } } clean{tmp_dir};
        auto cpath = hotp_counter_file_path((tmp_dir / "shared.sec").string());

        constexpr int kThreads = 4, kPerThread = 25;
        std::mutex out_mtx;
        std::vector<std::uint64_t> issued;
        issued.reserve(kThreads * kPerThread);
        {
            std::vector<std::jthread> workers;
            for (int t = 0; t < kThreads; ++t) {
                workers.emplace_back([&] {
                    std::uint64_t local_counter = 0; // Separate profile starting from stale cached 0!
                    for (int i = 0; i < kPerThread; ++i) {
                        auto c = next_hotp_counter(local_counter, cpath);
                        check(c.has_value(), c ? "" : "R2 M-9 next_hotp_counter: " + c.error());
                        std::lock_guard lk(out_mtx);
                        issued.push_back(*c);
                    }
                });
            }
        }
        std::ranges::sort(issued);
        check(issued.size() == kThreads * kPerThread, "R2 M-9 total issued count");
        for (std::size_t i = 0; i < issued.size(); ++i)
            check(issued[i] == i, "R2 M-9 strictly unique monotonic HOTP counters under concurrency");
        auto persisted = load_hotp_counter(cpath);
        check(persisted && *persisted == kThreads * kPerThread, "R2 M-9 persisted counter equals 100");
    }

    inline auto run_all() -> void {
        test_openvpn_control_r2();
        test_openconnect_dtls_r2();
        test_openconnect_xml_and_hotp_lock_r2();
    }
}
