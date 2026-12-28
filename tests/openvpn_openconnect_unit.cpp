import std;
import config;
import crypto;
import openvpn.types;
import openvpn.wire;
import openvpn.control;
import openvpn.session;
import openvpn.tls_crypt;
import openvpn.mssfix;
import openvpn.ovpn_parser;
import openconnect.types;
import openconnect.auth;
import openconnect.cstp;
import openconnect.dtls;
import relay.endpoints.vpn_dns_registry;
import relay.endpoints.openconnect_otp;
import rulefile;

#include "openvpn_v2_crypto_tests.hpp"
#include "openvpn_v2_proto_tests.hpp"
#include "openvpn_otp_dns_tests.hpp"
#include "openvpn_proto_edge_tests.hpp"

namespace {
    auto require(bool cond, std::string_view msg) -> void {
        if (!cond) {
            std::cerr << "FAIL: " << msg << '\n';
            std::exit(1);
        }
    }

    auto make_static_key_pem() -> std::string {
        std::string pem = "-----BEGIN OpenVPN Static key V1-----\n";
        for (int line = 0; line < 16; ++line) {
            for (int b = 0; b < 16; ++b) {
                auto v = static_cast<unsigned>((line * 17 + b * 13 + 7) & 0xff);
                pem += std::format("{:02x}", v);
            }
            pem += '\n';
        }
        pem += "-----END OpenVPN Static key V1-----\n";
        return pem;
    }

    auto test_openvpn_tls_auth_and_tls_crypt() -> void {
        using namespace openvpn;
        auto pem = make_static_key_pem();
        auto key = parse_static_key_v1(pem);
        require(key.has_value(), "parse_static_key_v1");

        ControlPacket orig{
            .opcode = Opcode::control_hard_reset_client_v2,
            .key_id = 0,
            .session_id = 0x1122334455667788ull,
            .packet_id = 0,
        };
        auto plain = encode_control_packet(orig);
        require(plain.has_value(), "encode_control_packet");

        // 1. tls-auth (HMAC-SHA256, key-direction 1 on client / 0 on server).
        TlsAuthCodec cli_ta, srv_ta;
        require(cli_ta.init(*key, KeyDirection::client_1, false, false), "cli tls-auth init");
        require(srv_ta.init(*key, KeyDirection::client_1, true, false), "srv tls-auth init");
        auto ta_wire = cli_ta.wrap(*plain, 1700000001u);
        require(ta_wire.has_value(), "tls-auth wrap");
        auto ta_unwrapped = srv_ta.unwrap(*ta_wire);
        require(ta_unwrapped && *ta_unwrapped == *plain, "tls-auth unwrap matches plain");
        // Replay rejected.
        require(!srv_ta.unwrap(*ta_wire).has_value(), "tls-auth replay rejected");
        // P2-3: Advancing timestamp with higher packet_id preserves replay window bitmap!
        {
            ControlReplayWindow rw;
            require(rw.check_and_record(1, 100) && rw.check_and_record(2, 100), "seed replay window");
            require(rw.check_and_record(3, 101), "timestamp bump with higher pid accepted");
            require(!rw.check_and_record(2, 101), "P2-3 duplicate pid after timestamp bump still rejected");
            require(rw.check_and_record(1, 200), "new key epoch with higher timestamp & reset pid accepted");
        }
        // Tampered packet rejected.
        auto tampered = *ta_wire;
        tampered.back() ^= 0x01;
        require(!srv_ta.unwrap(tampered).has_value(), "tls-auth tamper rejected");

        // 2. tls-auth (HMAC-SHA1, bidirectional).
        TlsAuthCodec sha1_a, sha1_b;
        require(sha1_a.init(*key, KeyDirection::bidirectional, false, true), "sha1 tls-auth init a");
        require(sha1_b.init(*key, KeyDirection::bidirectional, true, true), "sha1 tls-auth init b");
        auto sha1_wire = sha1_a.wrap(*plain, 1700000002u);
        require(sha1_wire && sha1_wire->size() == plain->size() + 20 + 8, "sha1 tag length 20");
        auto sha1_plain = sha1_b.unwrap(*sha1_wire);
        require(sha1_plain && *sha1_plain == *plain, "sha1 tls-auth unwrap");

        // 3. tls-crypt (AES-256-CTR + HMAC-SHA256) bidirectional client <-> server.
        ControlPacket ctrl_msg{
            .opcode = Opcode::control_v1,
            .key_id = 0,
            .session_id = 0xaabbccddeeff0011ull,
            .acks = {0},
            .remote_session_id = 0x1122334455667788ull,
            .packet_id = 1,
            .payload = {'S', 'E', 'C', 'R', 'E', 'T', '_', 'T', 'L', 'S', '_', 'B', 'Y', 'T', 'E', 'S'},
        };
        auto ctrl_plain = encode_control_packet(ctrl_msg);
        require(ctrl_plain.has_value(), "encode control_v1");

        TlsCryptCodec cli_tc, srv_tc;
        require(cli_tc.init(*key, false), "cli tls-crypt init");
        require(srv_tc.init(*key, true), "srv tls-crypt init");
        auto tc_wire = cli_tc.wrap(*ctrl_plain, 1700000010u);
        require(tc_wire.has_value(), "tls-crypt wrap");
        // Plaintext payload must not appear in cleartext inside wire bytes!
        std::string_view wire_sv(reinterpret_cast<char const*>(tc_wire->data()), tc_wire->size());
        require(!wire_sv.contains("SECRET_TLS_BYTES"), "tls-crypt encrypts control body");
        auto tc_plain = srv_tc.unwrap(*tc_wire);
        require(tc_plain && *tc_plain == *ctrl_plain, "tls-crypt unwrap exact match");
        require(!srv_tc.unwrap(*tc_wire).has_value(), "tls-crypt replay rejected");

        // Server -> Client direction.
        auto s2c_wire = srv_tc.wrap(*ctrl_plain, 1700000011u);
        require(s2c_wire.has_value(), "tls-crypt s2c wrap");
        auto s2c_plain = cli_tc.unwrap(*s2c_wire);
        require(s2c_plain && *s2c_plain == *ctrl_plain, "tls-crypt s2c unwrap");
        auto tc_bad = *s2c_wire;
        tc_bad[20] ^= 0x80;
        require(!cli_tc.unwrap(tc_bad).has_value(), "tls-crypt tampered tag rejected");
    }

    auto test_openvpn_push_mtls_and_server() -> void {
        using namespace openvpn;
        // 1. Extended PUSH_REPLY encode/parse round-trip.
        PushConfig push{};
        push.topology_subnet = true;
        push.local_v4 = std::array<std::uint8_t, 4>{10, 8, 0, 2};
        push.netmask_v4 = std::array<std::uint8_t, 4>{255, 255, 255, 0};
        push.gateway_v4 = std::array<std::uint8_t, 4>{10, 8, 0, 1};
        push.local_v6 = std::array<std::uint8_t, 16>{0xfd, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
        push.prefix_v6 = 64;
        push.gateway_v6 = std::array<std::uint8_t, 16>{0xfd, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        push.redirect_gateway = true;
        push.redirect_gateway_v6 = true;
        push.routes_v4.push_back({{192, 168, 10, 0}, {255, 255, 255, 0}, std::array<std::uint8_t, 4>{10, 8, 0, 1}});
        push.routes_v6.push_back({{0xfd, 0x20}, 48, std::nullopt});
        push.dns_servers = {"1.1.1.1", "8.8.8.8"};
        push.search_domains = {"corp.example"};
        push.mtu = 1420;
        push.peer_id = 42;
        push.cipher = Cipher::aes_256_gcm;
        push.ping_s = 15;
        push.ping_restart_s = 90;

        auto encoded_push = encode_push_reply(push);
        auto parsed_push = parse_push_reply(encoded_push);
        require(parsed_push.has_value(), "parse_push_reply round-trip");
        require(parsed_push->local_v4 == push.local_v4 && parsed_push->netmask_v4 == push.netmask_v4, "push IPv4");
        require(parsed_push->local_v6 == push.local_v6 && parsed_push->prefix_v6 == 64 && parsed_push->gateway_v6 == push.gateway_v6, "push IPv6");
        require(parsed_push->routes_v4.size() == 1 && parsed_push->routes_v4[0] == push.routes_v4[0], "push routes_v4");
        require(parsed_push->routes_v6.size() == 1 && parsed_push->routes_v6[0] == push.routes_v6[0], "push routes_v6");
        require(parsed_push->dns_servers == push.dns_servers && parsed_push->search_domains == push.search_domains, "push DNS/domain");
        require(parsed_push->redirect_gateway && parsed_push->redirect_gateway_v6 && parsed_push->topology_subnet, "push flags");
        require(parsed_push->mtu == 1420 && parsed_push->peer_id == 42 && parsed_push->ping_s == 15 && parsed_push->ping_restart_s == 90, "push scalars");
        // R8 P2-3: omitted ping/ping-restart must stay std::nullopt (do not clobber local keepalive 0); explicit ping 0 preserved.
        {
            auto no_ping = parse_push_reply("PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0");
            require(no_ping && !no_ping->ping_s.has_value() && !no_ping->ping_restart_s.has_value(), "R8 P2-3 omitted ping stays nullopt");
            std::uint16_t local_ping = 0;
            std::uint32_t local_restart = 60;
            apply_push_keepalive(local_ping, local_restart, *no_ping);
            require(local_ping == 0 && local_restart == 60, "R8 P2-3 local keepalive 0 preserved when server omits ping");
            auto pushed_15 = parse_push_reply("PUSH_REPLY,ping 15,ping-restart 45");
            require(pushed_15 && pushed_15->ping_s == 15 && pushed_15->ping_restart_s == 45, "R8 P2-3 explicit ping 15 parsed");
            apply_push_keepalive(local_ping, local_restart, *pushed_15);
            require(local_ping == 15 && local_restart == 45, "R8 P2-3 explicit server ping 15 applied");
            for (std::uint32_t seconds : {0u, 65535u, 65536u, 86400u}) {
                PushConfig config;
                config.ping_restart_s = seconds;
                auto decoded = parse_push_reply(encode_push_reply(config));
                require(decoded && decoded->ping_restart_s == seconds, "ping-restart PUSH_REPLY round trip");
                apply_push_keepalive(local_ping, local_restart, *decoded);
                require(local_ping == 15 && local_restart == seconds, "ping-restart preserves the local interval");
            }
            require(!parse_push_reply("PUSH_REPLY,ping-restart 86401"), "reject PUSH_REPLY timeout over 24h");
            PushConfig dirty; dirty.dns_servers = {"1.1.1.1", "8.8.8.8,redirect-gateway"}; dirty.search_domains = {"ok.local", "bad\nline"};
            auto enc_dirty = encode_push_reply(dirty);
            require(enc_dirty.contains("1.1.1.1") && !enc_dirty.contains("redirect-gateway") && !enc_dirty.contains("bad\nline") &&
                    !enc_dirty.contains("ping"), "P2-7 strip injected + R8 P2-3 omit unset ping");
        }
        // A-H3: ControlChannel reorder buffer must enforce strict 64 KiB byte cap.
        {
            ControlChannel cc(0x1111, true);
            ControlPacket rst{.opcode = Opcode::control_hard_reset_client_v2, .key_id = 0,
                              .session_id = 0x2222, .packet_id = 0};
            require(cc.on_packet(rst, 100).has_value(), "A-H3 server reset accepted");
            std::vector<std::uint8_t> big_payload(20000, 0x41);
            // Send out-of-order pids 2, 3, 4 (missing pid 1) -> 60 KiB buffered ok; pid 5 pushes > 64 KiB -> rejected!
            for (std::uint32_t pid = 2; pid <= 4; ++pid) {
                ControlPacket cp{.opcode = Opcode::control_v1, .key_id = 0, .session_id = 0x2222,
                                 .remote_session_id = 0x1111, .packet_id = pid, .payload = big_payload};
                auto r = cc.on_packet(cp, 100);
                require(r.has_value(), "A-H3 reorder <= 64KiB accepted");
            }
            ControlPacket over{.opcode = Opcode::control_v1, .key_id = 0, .session_id = 0x2222,
                               .remote_session_id = 0x1111, .packet_id = 5, .payload = big_payload};
            require(!cc.on_packet(over, 100).has_value(), "A-H3 reorder > 64KiB rejected");
        }
        require(!parse_push_reply("PUSH_REPLYbogus").has_value(), "P2-7 PUSH_REPLY delimiter");
    }

    auto test_openconnect_dtls_and_fallback() -> void {
        using namespace openconnect;
        // 1. Auth XML/HTTP phase & DTLS header negotiation.
        AuthRequest req{};
        req.group = "corp-mtls";
        req.client_cert_auth = true;
        req.client_cert_fingerprint_hex = std::string(64, 'a');
        auto http_req = build_http_auth_request("vpn.example.com", req, false);
        require(http_req.contains("X-Client-Cert-SHA256: ") && http_req.contains("<auth/>") && !http_req.contains("<password>"),
                "mTLS cert-only XML auth request");
        auto auth_ok = parse_config_auth_response(
            R"(<?xml version="1.0"?><config-auth client="vpn" type="complete"><session-token>tok-mtls-123</session-token></config-auth>)");
        require(auth_ok && auth_ok->authenticated && auth_ok->cert_auth_accepted && auth_ok->cookie == "tok-mtls-123",
                "mTLS auth response parsed");

        // A-M8: CSTP CONNECT advertises DTLS 1.2 ciphers only (never DTLS 1.3).
        auto cstp_req = build_cstp_connect_headers("vpn.example.com", auth_ok->cookie, 1400, "00112233", "AnyConnect 5.0", true);
        require(cstp_req.contains("X-DTLS12-CipherSuite:") && cstp_req.contains("ECDHE-RSA-AES256-GCM-SHA384") &&
                !cstp_req.contains("TLS_AES_") && !cstp_req.contains("TLS_CHACHA20_"),
                "A-M8 CSTP CONNECT advertises DTLS 1.2 ciphers only");
        auto parsed_hdr13 = parse_cstp_connect_headers(
            "HTTP/1.1 200 OK\r\nX-CSTP-Address: 10.77.0.5\r\nX-DTLS-Session-ID: aabbccdd\r\n"
            "X-DTLS12-CipherSuite: TLS_AES_256_GCM_SHA384\r\nX-DTLS-Port: 443\r\n\r\n");
        require(parsed_hdr13 && parsed_hdr13->dtls_version == DtlsVersion::none,
                "A-M8 DTLS 1.3 cipher response not negotiated");
        auto parsed_hdr = parse_cstp_connect_headers(
            "HTTP/1.1 200 OK\r\n"
            "X-CSTP-Address: 10.77.0.5\r\n"
            "X-DTLS-Session-ID: aabbccdd\r\n"
            "X-DTLS12-CipherSuite: ECDHE-RSA-AES256-GCM-SHA384\r\n"
            "X-DTLS-Port: 443\r\n"
            "X-DTLS-MTU: 1380\r\n"
            "X-DTLS-DPD: 25\r\n\r\n");
        require(parsed_hdr && parsed_hdr->dtls_version == DtlsVersion::dtls1_2 && parsed_hdr->dtls_mtu == 1380 && parsed_hdr->dtls_dpd_s == 25,
                "parsed DTLS 1.2 negotiation headers");

        // 2. Full DTLS 1.2 (AES-256-GCM, AES-128-GCM, ChaCha20-Poly1305) tunnel round-trips (split & coalesced)!
        auto run_dtls_suite = [](DtlsCipher cipher, bool coalesce) {
            std::array<std::uint8_t, 48> master{};
            require(crypto::random_bytes(master).has_value(), "dtls master secret rng");
            std::vector<std::uint8_t> sid{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04};

            DtlsConfig c_cfg{DtlsVersion::dtls1_2, cipher, false, sid, master, 1400};
            DtlsConfig s_cfg{DtlsVersion::dtls1_2, cipher, true, sid, master, 1400};
            DtlsTransport client, server;
            require(client.init(c_cfg).has_value() && server.init(s_cfg).has_value(), "DTLS init");

            auto ch = client.build_client_hello();
            require(ch.has_value() && !client.client_hello_acked(), "DTLS ClientHello");
            auto s_flight = server.on_handshake_datagram(*ch);
            require(s_flight && s_flight->size() == 3, "DTLS 1.2 ServerHello+CCS+Finished flight");

            // A-M9: Spoofed/corrupt datagram must not advance client_hello_acked().
            std::vector<std::uint8_t> junk{22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4};
            require(!client.on_handshake_datagram(junk).has_value() && !client.client_hello_acked(),
                    "A-M9 corrupt datagram keeps ClientHello unacked");
            // A-M9: Coalesced ServerHello + tampered Finished must rollback cleanly and keep ClientHello unacked.
            {
                std::vector<std::uint8_t> bad_coal = (*s_flight)[0];
                auto bad_fin = (*s_flight)[2];
                bad_fin.back() ^= 0xff;
                bad_coal.insert(bad_coal.end(), (*s_flight)[1].begin(), (*s_flight)[1].end());
                bad_coal.insert(bad_coal.end(), bad_fin.begin(), bad_fin.end());
                require(!client.on_handshake_datagram(bad_coal).has_value() && !client.client_hello_acked(),
                        "A-M9 bad coalesced Finished rolls back state");
            }

            std::vector<std::vector<std::uint8_t>> c_flight;
            if (coalesce) {
                std::vector<std::uint8_t> combined;
                for (auto const& d : *s_flight) combined.insert(combined.end(), d.begin(), d.end());
                auto r = client.on_handshake_datagram(combined);
                require(r.has_value(), "A-M9 client processes coalesced ServerHello+CCS+Finished in 1 UDP datagram");
                c_flight = std::move(*r);
            } else {
                for (auto const& dgram : *s_flight) {
                    auto r = client.on_handshake_datagram(dgram);
                    require(r.has_value(), "client process server flight");
                    for (auto& out : *r) c_flight.push_back(std::move(out));
                }
            }
            require(client.established() && client.client_hello_acked() && !c_flight.empty(), "DTLS client established");

            if (coalesce) {
                std::vector<std::uint8_t> combined;
                for (auto const& d : c_flight) combined.insert(combined.end(), d.begin(), d.end());
                require(server.on_handshake_datagram(combined).has_value(), "A-M9 server processes coalesced CCS+Finished");
            } else {
                for (auto const& dgram : c_flight) {
                    auto r = server.on_handshake_datagram(dgram);
                    require(r.has_value(), "server process client flight");
                }
            }
            require(server.established(), "DTLS server established");

            // Bidirectional AnyConnect DATA + DPD + replay rejection + tamper rejection.
            std::vector<std::uint8_t> payload{0x45, 0x00, 0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8};
            auto dg1 = client.seal_tunnel_frame(CstpType::data, payload);
            require(dg1.has_value(), "DTLS seal DATA");
            auto dec1 = server.open_tunnel_frame(*dg1);
            require(dec1 && dec1->type == CstpType::data && dec1->payload == payload, "DTLS open DATA");
            require(!server.open_tunnel_frame(*dg1).has_value(), "DTLS replay rejected");
            auto bad = *dg1; bad.back() ^= 0xff;
            require(!server.open_tunnel_frame(bad).has_value(), "DTLS tamper rejected");

            auto dpd = server.seal_tunnel_frame(CstpType::dpd_req, {});
            require(dpd.has_value(), "DTLS server seal DPD_REQ");
            auto dec_dpd = client.open_tunnel_frame(*dpd);
            require(dec_dpd && dec_dpd->type == CstpType::dpd_req, "DTLS client open DPD_REQ");
            std::vector<std::uint8_t> max_ok(16383, 0x22);
            auto ok_dg = client.seal_tunnel_frame(CstpType::data, max_ok);
            require(ok_dg.has_value(), "P1-3 16383B DTLS payload allowed");
            auto ok_open = server.open_tunnel_frame(*ok_dg);
            require(ok_open && ok_open->payload.size() == 16383, "P1-3 16383B DTLS roundtrip");
            std::vector<std::uint8_t> too_big(16384, 0x33);
            require(!client.seal_tunnel_frame(CstpType::data, too_big).has_value(), "P1-3 >16383B DTLS payload rejected");
        };

        run_dtls_suite(DtlsCipher::aes_256_gcm, false);
        run_dtls_suite(DtlsCipher::aes_128_gcm, false);
        run_dtls_suite(DtlsCipher::chacha20_poly1305, false);
        run_dtls_suite(DtlsCipher::aes_256_gcm, true);
        run_dtls_suite(DtlsCipher::chacha20_poly1305, true);

        // A-M8: DTLS 1.3 must be rejected by DtlsTransport::init until RFC 9147 compliant.
        {
            std::array<std::uint8_t, 48> ms{};
            std::vector<std::uint8_t> sid{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4};
            DtlsTransport dtls13;
            require(!dtls13.init({DtlsVersion::dtls1_3, DtlsCipher::aes_256_gcm, false, sid, ms, 1400}).has_value(),
                    "A-M8 DtlsTransport::init rejects DTLS 1.3");
        }

        // Verify DTLS 1.3 RFC 9147 16-bit sequence wraparound reconstruction (65535 -> 65536).
        DtlsReplayWindow win;
        require(win.check_and_record(65534) && win.check_and_record(65535), "seed near 16-bit wrap");
        require(win.reconstruct_seq16(0) == 65536, "reconstruct_seq16 wraps to 65536");
        require(win.reconstruct_seq16(65533) == 65533, "reconstruct_seq16 handles slight reorder across wrap");

        // 3. Automatic DTLS -> CSTP TCP fallback scenarios!
        {
            Session s; s.on_connected(true); require(s.dtls_active(), "session starts with DTLS enabled");
            DtlsFallbackController fb(5000, 10000, 3, 5); fb.begin_handshake(1000);
            require(fb.poll(4000, s) == FallbackAction::none && s.dtls_active(), "within handshake deadline");
            require(fb.poll(6000, s) == FallbackAction::fallback_to_cstp && !s.dtls_active() &&
                    fb.reason() == FallbackReason::handshake_timeout, "handshake timeout triggers CSTP fallback");
        }
        {
            Session s; s.on_connected(true);
            DtlsFallbackController fb(5000, 10000, 2, 5); fb.begin_handshake(0); fb.on_established(500);
            require(fb.poll(10500, s) == FallbackAction::send_dpd_req && s.dtls_active(), "missed DPD #1");
            require(fb.poll(20500, s) == FallbackAction::send_dpd_req && s.dtls_active(), "missed DPD #2");
            require(fb.poll(30500, s) == FallbackAction::fallback_to_cstp && !s.dtls_active() &&
                    fb.reason() == FallbackReason::dpd_timeout, "DPD timeout triggers CSTP fallback");
        }
        {
            Session s; s.on_connected(true);
            DtlsFallbackController fb(5000, 10000, 3, 2); fb.begin_handshake(0); fb.on_established(100);
            // A-M10: Invalid/replayed UDP datagrams must NOT increment transport errors or kill DTLS.
            for (int i = 0; i < 20; ++i)
                require(fb.on_invalid_datagram() == FallbackAction::none && s.dtls_active(), "A-M10 invalid datagrams never kill DTLS");
            require(fb.on_transport_error(s) == FallbackAction::none && s.dtls_active(), "error #1 tolerated");
            require(fb.on_transport_error(s) == FallbackAction::fallback_to_cstp && !s.dtls_active() &&
                    fb.reason() == FallbackReason::transport_error, "consecutive UDP errors trigger CSTP fallback");
        }
    }

    auto test_kdl_openvpn_and_openconnect_config() -> void {
        for (auto seconds : {0u, 65535u, 65536u, 86400u, 86401u}) {
            auto parsed = config::parse_kdl(std::format(R"kdl(
outbounds {{ direct; }}
endpoints {{
    openvpn-client "ov" {{
        server host="vpn.example" port=1194
        tls {{ server-name "vpn.example"; ca-file "/etc/nexus/ca.pem"; }}
        keepalive 15 {}
    }}
}}
routing {{ final "ov"; }}
)kdl", seconds));
            if (seconds > 86400) require(!parsed, "reject OpenVPN timeout over 24h");
            else require(parsed && std::get<config::OpenVpnClientEndpoint>(parsed->endpoints[0].config).keepalive_timeout_s == seconds,
                         "OpenVPN KDL keepalive timeout");
        }

        auto cfg = config::parse_kdl(
            "inbounds { inbound \"in\" type=\"socks5\" { listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }; }\n"
            "outbounds {\n  outbound \"direct\" type=\"direct\"\n"
            "  outbound \"sel\" type=\"selector\" { members \"ov-crypt\" \"ov-auth\" \"oc-dtls\"; }\n}\n"
            "endpoints {\n"
            "  endpoint \"ov-crypt\" type=\"openvpn-client\" {\n    server host=\"vpn.example\" port=1194\n"
            "    static-key-file \"/etc/nexus/ta.key\"\n    tls-auth-mode \"tls-crypt\"\n"
            "    tls { server-name \"vpn.example\"; ca-file \"/etc/nexus/ca.pem\"; }\n  }\n"
            "  endpoint \"ov-auth\" type=\"openvpn-client\" {\n    server host=\"vpn.example\" port=1195\n"
            "    static-key-file \"/etc/nexus/ta.key\"\n    tls-auth-mode \"tls-auth\"\n    key-direction 1\n    tls-auth-sha1 #true\n"
            "    tls { server-name \"vpn.example\"; ca-file \"/etc/nexus/ca.pem\"; }\n  }\n"
            "  endpoint \"oc-dtls\" type=\"openconnect\" {\n    server host=\"gw.example\" port=443\n"
            "    dtls #true\n    dtls-fallback #false\n    authentication cookie-file=\"/etc/nexus/oc.ck\"\n"
            "    tls { server-name \"gw.example\"; ca-file \"/etc/nexus/ca.pem\"; }\n  }\n"
            "}\nrouting { final \"sel\"; }\n");
        require(cfg.has_value(), cfg ? "ok" : "OpenVPN/OpenConnect KDL parse: " + cfg.error());
        require(cfg->endpoints.size() == 3 &&
                std::get<config::OpenVpnClientEndpoint>(cfg->endpoints[0].config).tls_auth_mode == config::OpenVpnTlsAuthMode::tls_crypt &&
                std::get<config::OpenVpnClientEndpoint>(cfg->endpoints[1].config).tls_auth_mode == config::OpenVpnTlsAuthMode::tls_auth &&
                std::get<config::OpenVpnClientEndpoint>(cfg->endpoints[1].config).key_direction == 1 &&
                std::get<config::OpenVpnClientEndpoint>(cfg->endpoints[1].config).tls_auth_sha1,
                "OpenVPN KDL tls-crypt/tls-auth fields");
        require(std::get<config::OpenConnectEndpoint>(cfg->endpoints[2].config).dtls &&
                !std::get<config::OpenConnectEndpoint>(cfg->endpoints[2].config).dtls_fallback, "OpenConnect KDL dtls/dtls-fallback fields");
        constexpr std::string_view pfx = "inbounds { inbound \"in\" type=\"socks5\" { listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }; }\n";
        // Legacy outbound type="openvpn" / "openconnect" must be rejected!
        require(!config::parse_kdl(std::string(pfx) +
            "outbounds { outbound \"direct\" type=\"direct\"; outbound \"oc\" type=\"openconnect\" { server host=\"gw.example\" port=443; authentication cookie-file=\"/etc/nexus/oc.ck\"; tls { server-name \"gw.example\"; ca-file \"/etc/nexus/ca.pem\"; }; }; }\nrouting { final \"oc\"; }\n").has_value(),
            "reject legacy outbound type=openconnect");
        // Modern KDL accepts mTLS client-cert-file/client-key-file on openconnect endpoint.
        auto mtls_cfg = config::parse_kdl(std::string(pfx) +
            "outbounds { outbound \"direct\" type=\"direct\"; }\n"
            "endpoints { endpoint \"oc\" type=\"openconnect\" { server host=\"gw.example\" port=443; tls { server-name \"gw.example\"; ca-file \"/etc/nexus/ca.pem\"; client-cert-file \"/etc/nexus/cli.crt\"; client-key-file \"/etc/nexus/cli.key\"; }; }; }\nrouting { final \"oc\"; }\n");
        require(mtls_cfg && std::get<config::OpenConnectEndpoint>(mtls_cfg->endpoints[0].config).client_cert_file == "/etc/nexus/cli.crt",
            "OpenConnect endpoint mTLS client-cert-file parsed");
        // P2-B3: fail closed on OpenConnect TCP detour + strict DTLS; allow direct detour (physical sockets).
        require(!config::parse_kdl(std::string(pfx) +
            "outbounds { outbound \"direct\" type=\"direct\"; outbound \"hop\" type=\"socks5\" { server host=\"127.0.0.1\" port=1081; }; }\n"
            "endpoints { endpoint \"oc\" type=\"openconnect\" { server host=\"gw.example\" port=443; dtls #true; dtls-fallback #false; detour \"hop\"; authentication cookie-file=\"/etc/nexus/oc.ck\"; tls { server-name \"gw.example\"; ca-file \"/etc/nexus/ca.pem\"; }; }; }\nrouting { final \"oc\"; }\n").has_value(),
            "P2-B3 reject OpenConnect TCP detour with strict DTLS");
        require(config::parse_kdl(std::string(pfx) +
            "outbounds { outbound \"direct\" type=\"direct\"; }\n"
            "endpoints { endpoint \"oc\" type=\"openconnect\" { server host=\"gw.example\" port=443; dtls #true; dtls-fallback #false; detour \"direct\"; authentication cookie-file=\"/etc/nexus/oc.ck\"; tls { server-name \"gw.example\"; ca-file \"/etc/nexus/ca.pem\"; }; }; }\nrouting { final \"oc\"; }\n").has_value(),
            "P2-B3 allow OpenConnect direct detour with strict DTLS");
    }
}

int main() {
    test_openvpn_tls_auth_and_tls_crypt();
    test_openvpn_push_mtls_and_server();
    ovpn_v2_tests::run_all();
    ovpn_otp_dns_tests::run_all();
    ovpn_r2_proto_tests::run_all();
    test_openconnect_dtls_and_fallback();
    test_kdl_openvpn_and_openconnect_config();
    std::cout << "openvpn_openconnect_unit: ALL PASSED\n";
    return 0;
}
