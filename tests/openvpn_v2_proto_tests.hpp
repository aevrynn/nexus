// OpenVPN v2 auth-token, PullFilter, MSSFix IPv4/IPv6, server handshake, and .ovpn parser unit tests.
// Included by tests/openvpn_openconnect_unit.cpp after openvpn_v2_crypto_tests.hpp.

namespace ovpn_v2_tests {
    inline auto compute_tcp_checksum_v4(std::span<std::uint8_t const> ip_pkt) -> std::uint16_t {
        std::size_t const ihl = static_cast<std::size_t>(ip_pkt[0] & 0x0fu) * 4u;
        auto tcp = ip_pkt.subspan(ihl);
        std::uint32_t sum = 6u + static_cast<std::uint32_t>(tcp.size());
        auto add_be16 = [&](std::uint8_t hi, std::uint8_t lo) { sum += (static_cast<std::uint32_t>(hi) << 8) | lo; };
        for (std::size_t i = 12; i < 20; i += 2) add_be16(ip_pkt[i], ip_pkt[i + 1]);
        for (std::size_t i = 0; i < tcp.size(); i += 2) {
            std::uint8_t hi = (i == 16) ? 0u : tcp[i];
            std::uint8_t lo = (i + 1 >= tcp.size() || i == 16) ? 0u : tcp[i + 1];
            add_be16(hi, lo);
        }
        while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
        return static_cast<std::uint16_t>(~sum);
    }

    inline auto compute_tcp_checksum_v6(std::span<std::uint8_t const> ip_pkt, std::size_t tcp_off) -> std::uint16_t {
        auto tcp = ip_pkt.subspan(tcp_off);
        std::uint32_t const tcp_len = static_cast<std::uint32_t>(tcp.size());
        std::uint32_t sum = 6u + (tcp_len >> 16) + (tcp_len & 0xffffu);
        auto add_be16 = [&](std::uint8_t hi, std::uint8_t lo) { sum += (static_cast<std::uint32_t>(hi) << 8) | lo; };
        for (std::size_t i = 8; i < 40; i += 2) add_be16(ip_pkt[i], ip_pkt[i + 1]);
        for (std::size_t i = 0; i < tcp.size(); i += 2) {
            std::uint8_t hi = (i == 16) ? 0u : tcp[i];
            std::uint8_t lo = (i + 1 >= tcp.size() || i == 16) ? 0u : tcp[i + 1];
            add_be16(hi, lo);
        }
        while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
        return static_cast<std::uint16_t>(~sum);
    }

    inline auto test_auth_token_pull_filters_mssfix_and_server() -> void {
        // 1. Extended PUSH_REPLY with auth-token, auth-token-user, auth-nocache, block-outside-dns, DNS v2.
        PushConfig p{};
        p.local_v4 = std::array<std::uint8_t, 4>{10, 9, 0, 5};
        p.netmask_v4 = std::array<std::uint8_t, 4>{255, 255, 255, 0};
        p.auth_token = "sess-tok-abcdef012345";
        p.auth_token_user = "YWxpY2U="; // base64("alice")
        p.auth_nocache = true;
        p.block_outside_dns = true;
        p.dns_search_domains_v2 = {"corp.internal", "svc.local"};
        p.dns_servers_v2.push_back(PushedDnsServer{
            .priority = 0,
            .addresses = {"10.9.0.1", "[fd09::1]:853"},
            .resolve_domains = {"corp.internal"},
            .dnssec = "yes",
            .transport = "DoT",
            .sni = "dns.corp.internal",
        });
        p.explicit_exit_notify = 2;
        p.cipher = Cipher::aes_128_gcm;

        auto enc = encode_push_reply(p);
        auto dec = parse_push_reply(enc);
        req(dec.has_value(), "parse extended PUSH_REPLY");
        req(dec->auth_token == p.auth_token && dec->auth_token_user == p.auth_token_user, "auth-token round-trip");
        req(dec->auth_nocache && dec->block_outside_dns && dec->explicit_exit_notify == 2, "push flags round-trip");
        req(dec->dns_servers_v2 == p.dns_servers_v2 && dec->dns_search_domains_v2 == p.dns_search_domains_v2, "DNS v2 round-trip");
        req(dec->effective_dns_servers() == std::vector<std::string>{"10.9.0.1", "[fd09::1]:853"}, "effective DNS v2");
        auto creds = resolve_auth_token_credentials(*dec, "fallback");
        req(creds && creds->first == "alice" && creds->second == "sess-tok-abcdef012345", "resolve_auth_token_credentials");

        // 2. PullFilter accept / ignore / reject semantics.
        std::string_view sample_push =
            "PUSH_REPLY,ifconfig 10.9.0.2 255.255.255.0,redirect-gateway def1,"
            "route 10.10.0.0 255.255.0.0,route 192.168.1.0 255.255.255.0,block-outside-dns";
        std::vector<PullFilter> filters{
            {PullFilterAction::accept, "route 10.10."},
            {PullFilterAction::ignore, "route "},
            {PullFilterAction::ignore, "redirect-gateway"},
        };
        auto filtered = parse_push_reply(sample_push, filters);
        req(filtered.has_value() && !filtered->redirect_gateway, "pull-filter ignored redirect-gateway");
        req(filtered->routes_v4.size() == 1 && filtered->routes_v4[0].network == std::array<std::uint8_t, 4>{10, 10, 0, 0},
            "pull-filter accepted 10.10/16 and ignored 192.168.1/24");
        std::vector<PullFilter> reject_filters{{PullFilterAction::reject, "block-outside-dns"}};
        req(!parse_push_reply(sample_push, reject_filters).has_value(), "pull-filter reject aborts PUSH_REPLY");

        // 3. AUTH_FAILED / AUTH_PENDING & classify_control_message.
        req(classify_control_message(std::string_view("PUSH_REQUEST\0", 13)) == ControlMessageKind::push_request, "classify PUSH_REQUEST");
        req(classify_control_message("AUTH_FAILED,bad pass") == ControlMessageKind::auth_failed, "classify AUTH_FAILED");
        req(classify_control_message("AUTH_PENDING,timeout 90") == ControlMessageKind::auth_pending, "classify AUTH_PENDING");
        auto af_temp = parse_auth_failed("AUTH_FAILED,TEMP[backoff 30,advance remote]:rate limited");
        req(af_temp && af_temp->temporary && af_temp->backoff_s == 30 && af_temp->advance == "remote" &&
            af_temp->reason == "rate limited", "parse AUTH_FAILED TEMP");
        auto af_plain = parse_auth_failed(encode_auth_failed("invalid token"));
        req(af_plain && !af_plain->temporary && af_plain->reason == "invalid token", "AUTH_FAILED round-trip");
        auto ap = parse_auth_pending(encode_auth_pending(120));
        req(ap && ap->timeout_s == 120, "AUTH_PENDING round-trip");
        auto ap_eq = parse_auth_pending("AUTH_PENDING,timeout=45,method=webauth");
        req(ap_eq && ap_eq->timeout_s == 45, "AUTH_PENDING timeout=45");

        // 4. MSSFix IPv4 (even & odd MSS option offsets) + IPv6 (direct & extension header) RFC 1624 checksum verification.
        auto test_v4_mss = [](bool odd_offset, std::uint8_t flags) {
            std::vector<std::uint8_t> pkt(20 + 28, 0);
            pkt[0] = 0x45; pkt[3] = static_cast<std::uint8_t>(pkt.size());
            pkt[8] = 64; pkt[9] = 6;
            pkt[12] = 10; pkt[13] = 8; pkt[14] = 0; pkt[15] = 2;
            pkt[16] = 93; pkt[17] = 184; pkt[18] = 216; pkt[19] = 34;
            auto tcp = std::span(pkt).subspan(20);
            tcp[0] = 0xc0; tcp[1] = 0x01; tcp[2] = 0x01; tcp[3] = 0xbb;
            tcp[12] = (7u << 4); tcp[13] = flags; tcp[14] = 0xff; tcp[15] = 0xff;
            std::size_t mss_off = odd_offset ? 21u : 20u;
            if (odd_offset) tcp[20] = 1;
            tcp[mss_off] = 2; tcp[mss_off + 1] = 4; tcp[mss_off + 2] = 0x05; tcp[mss_off + 3] = 0xb4; // 1460
            auto csum = compute_tcp_checksum_v4(pkt);
            tcp[16] = static_cast<std::uint8_t>(csum >> 8); tcp[17] = static_cast<std::uint8_t>(csum & 0xffu);

            req(is_tcp_syn_packet(pkt) == ((flags & 0x02u) != 0), "is_tcp_syn_packet matches IPv4 SYN flag");
            bool changed = mssfix_clamp(pkt, 1360);
            if ((flags & 0x02u) == 0) { req(!changed, "MSSFix ignores non-SYN IPv4"); return; }
            req(changed, "MSSFix clamps IPv4 SYN/SYN-ACK");
            req(static_cast<std::uint16_t>((tcp[mss_off + 2] << 8) | tcp[mss_off + 3]) == 1360, "IPv4 MSS == 1360");
            req(static_cast<std::uint16_t>((tcp[16] << 8) | tcp[17]) == compute_tcp_checksum_v4(pkt), "IPv4 TCP checksum exact");
            req(!mssfix_clamp(pkt, 1360), "MSSFix idempotent");
        };
        test_v4_mss(false, 0x02);
        test_v4_mss(true, 0x12);
        test_v4_mss(false, 0x10);
        {
            // UDP IPv4, fragmented IPv4, and truncated packets must fast-skip without copying.
            std::vector<std::uint8_t> udp4(48, 0);
            udp4[0] = 0x45; udp4[3] = 48; udp4[9] = 17; udp4[33] = 0x02;
            req(!is_tcp_syn_packet(udp4), "is_tcp_syn_packet skips IPv4 UDP");
            std::vector<std::uint8_t> frag4(48, 0);
            frag4[0] = 0x45; frag4[3] = 48; frag4[6] = 0x20; frag4[9] = 6; frag4[33] = 0x02;
            req(!is_tcp_syn_packet(frag4), "is_tcp_syn_packet skips fragmented IPv4");
            req(!is_tcp_syn_packet(std::span(udp4).first(12)), "is_tcp_syn_packet skips truncated");
        }

        auto test_v6_mss = [](bool with_ext_hdr, bool odd_offset) {
            std::size_t const ext_len = with_ext_hdr ? 8u : 0u;
            std::size_t const tcp_off = 40u + ext_len;
            std::vector<std::uint8_t> pkt(tcp_off + 28, 0);
            pkt[0] = 0x60;
            std::uint16_t const plen = static_cast<std::uint16_t>(ext_len + 28);
            pkt[4] = static_cast<std::uint8_t>(plen >> 8); pkt[5] = static_cast<std::uint8_t>(plen & 0xffu);
            pkt[6] = with_ext_hdr ? 0u : 6u; pkt[7] = 64;
            pkt[8] = 0xfd; pkt[23] = 2; pkt[24] = 0x26; pkt[39] = 1;
            if (with_ext_hdr) { pkt[40] = 6; pkt[41] = 0; }
            auto tcp = std::span(pkt).subspan(tcp_off);
            tcp[0] = 0xd0; tcp[1] = 0x02; tcp[2] = 0x00; tcp[3] = 0x50;
            tcp[12] = (7u << 4); tcp[13] = 0x02; tcp[14] = 0x80; tcp[15] = 0x00;
            std::size_t mss_off = odd_offset ? 21u : 20u;
            if (odd_offset) tcp[20] = 1;
            tcp[mss_off] = 2; tcp[mss_off + 1] = 4; tcp[mss_off + 2] = 0x05; tcp[mss_off + 3] = 0xa0; // 1440
            auto csum = compute_tcp_checksum_v6(pkt, tcp_off);
            tcp[16] = static_cast<std::uint8_t>(csum >> 8); tcp[17] = static_cast<std::uint8_t>(csum & 0xffu);

            req(is_tcp_syn_packet(pkt), "is_tcp_syn_packet detects IPv6 SYN (with/without ext hdr)");
            auto non_syn = pkt; non_syn[tcp_off + 13] = 0x10;
            req(!is_tcp_syn_packet(non_syn), "is_tcp_syn_packet skips IPv6 non-SYN ACK");
            req(mssfix_clamp_for_ipv4_budget(pkt, 1360), "IPv6 MSSFix clamps to 1340");
            req(static_cast<std::uint16_t>((tcp[mss_off + 2] << 8) | tcp[mss_off + 3]) == 1340, "IPv6 MSS == 1340");
            req(static_cast<std::uint16_t>((tcp[16] << 8) | tcp[17]) == compute_tcp_checksum_v6(pkt, tcp_off), "IPv6 TCP checksum exact");
        };
        test_v6_mss(false, false);
        test_v6_mss(true, true);

        // 5. Full client <-> server KeyMethod2 + PUSH_REQUEST -> PUSH_REPLY + DataChannel round-trip.
        ControlChannel cli_ctrl(0xaaaa1111ull, false), srv_ctrl(0xbbbb2222ull, true);
        req(srv_ctrl.on_packet(cli_ctrl.begin_client_reset_v3(100), 100).has_value() && srv_ctrl.client_used_v3_reset(), "srv V3 reset");
        req(cli_ctrl.on_packet(srv_ctrl.make_server_reset(110), 110).has_value(), "cli accepts server reset");

        KeyMethod2Client km_cli;
        req(crypto::random_bytes(km_cli.pre_master).has_value() && crypto::random_bytes(km_cli.random1).has_value() &&
            crypto::random_bytes(km_cli.random2).has_value(), "rng km_cli");
        km_cli.options = build_options_string(Transport::udp, Cipher::aes_256_gcm, 1400, false);
        km_cli.username = "bob"; km_cli.password = "s3cr3t";
        km_cli.peer_info = build_client_peer_info({}, 1400, true);
        auto km_cli_wire = encode_key_method2_client(km_cli);
        req(km_cli_wire.has_value(), "encode km_cli");

        ServerHandshakeConfig sh_cfg{};
        sh_cfg.data_ciphers = {Cipher::aes_128_gcm, Cipher::aes_256_gcm};
        sh_cfg.peer_id = 12;
        sh_cfg.push_config.topology_subnet = true;
        sh_cfg.push_config.local_v4 = std::array<std::uint8_t, 4>{10, 8, 0, 12};
        sh_cfg.push_config.auth_token = "srv-tok-999";
        auto sh_res = srv_ctrl.server_process_key_method2(*km_cli_wire, sh_cfg);
        req(sh_res && sh_res->negotiated_cipher == Cipher::aes_128_gcm && sh_res->client_km.username == "bob",
            "server_process_key_method2 negotiated AES-128-GCM");

        auto km_srv_dec = decode_key_method2_server(sh_res->server_km_wire);
        req(km_srv_dec && km_srv_dec->peer_info.contains("IV_CIPHERS=AES-128-GCM:AES-256-GCM"), "decode km_srv + peer_info");
        auto cli_keys = derive_key_method2_keys(km_cli.pre_master, km_cli.random1, km_srv_dec->random1,
            km_cli.random2, km_srv_dec->random2, cli_ctrl.local_session_id(), cli_ctrl.remote_session_id(), false);
        req(cli_keys.has_value(), "derive client keys");

        auto push_wire = srv_ctrl.server_handle_control_message(std::string_view("PUSH_REQUEST\0", 13), sh_res->effective_push);
        req(push_wire && push_wire->has_value(), "server_handle_control_message PUSH_REQUEST");
        auto parsed_push = parse_push_reply(std::string_view(reinterpret_cast<char const*>((*push_wire)->data()), (*push_wire)->size()));
        req(parsed_push && parsed_push->cipher == Cipher::aes_128_gcm && parsed_push->peer_id == 12 &&
            parsed_push->auth_token == "srv-tok-999", "client parsed server PUSH_REPLY");

        DataChannel cdc, sdc;
        req(cdc.init(*parsed_push->cipher, *cli_keys, *parsed_push->peer_id, 0, 200).has_value() &&
            sdc.init(sh_res->negotiated_cipher, sh_res->keys, sh_cfg.peer_id, 0, 200).has_value(), "e2e dc init");
        std::vector<std::uint8_t> ip_msg{0x45, 0, 0, 20, 1, 2, 3, 4, 5, 6};
        auto sealed = cdc.seal_data_v2(ip_msg);
        req(sealed && *sdc.open_data_v2(*sealed, 210) == ip_msg, "e2e c2s DATA_V2");
        auto reply = sdc.seal_data_v2(ip_msg);
        req(reply && *cdc.open_data_v2(*reply, 220) == ip_msg, "e2e s2c DATA_V2");
    }

    inline auto test_ovpn_parser() -> void {
        constexpr std::string_view full_ovpn = R"(
# Standard modern OpenVPN 2.6 client profile
client
dev tun
proto tcp-client
remote vpn1.example.com 443 tcp4-client
remote vpn2.example.com 1194 udp
remote-random
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA256
key-direction 1
tun-mtu 1420
mssfix 1360 fixed
keepalive 10 60
reneg-sec 1800
reneg-bytes 67108864
reneg-pkts 50000
explicit-exit-notify 2
route-nopull
pull-filter accept "route 10.0."
pull-filter ignore "redirect-gateway def1"
verify-x509-name "CN=vpn.example.com" name
peer-fingerprint AA:BB:CC:DD
<ca>
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
MIIC
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
MIIE
-----END PRIVATE KEY-----
</key>
<tls-auth>
-----BEGIN OpenVPN Static key V1-----
deadbeef
-----END OpenVPN Static key V1-----
</tls-auth>
<auth-user-pass>
alice
hunter2
</auth-user-pass>
)";
        for (auto seconds : {0u, 65535u, 65536u, 86400u, 86401u}) {
            for (auto directive : {"keepalive 10", "ping-restart"}) {
                auto config = parse_ovpn(std::format("client\ndev tun\nremote vpn.example 1194\n{} {}\n", directive, seconds));
                if (seconds > 86400) req(!config, "reject .ovpn timeout over 24h");
                else req(config && config->ping_restart_s == seconds, ".ovpn timeout preserves 24h range");
            }
        }
        auto parsed = parse_ovpn(full_ovpn);
        req(parsed.has_value(), parsed ? "" : parsed.error().c_str());
        req(parsed->client_mode && parsed->dev == "tun" && parsed->proto == Transport::tcp, "ovpn basic fields");
        req(parsed->remotes.size() == 2 && parsed->remotes[0].host == "vpn1.example.com" &&
            parsed->remotes[0].port == 443 && parsed->remotes[0].transport == Transport::tcp &&
            parsed->remotes[1].host == "vpn2.example.com" && parsed->remotes[1].port == 1194 &&
            parsed->remotes[1].transport == Transport::udp && parsed->remote_random, "ovpn remotes");
        req(parsed->data_ciphers.size() == 3 && parsed->data_ciphers[1] == Cipher::aes_128_gcm &&
            parsed->auth == "SHA256" && parsed->key_direction == KeyDirection::client_1, "ovpn crypto fields");
        req(parsed->tun_mtu == 1420 && parsed->mssfix == 1360 && parsed->mssfix_fixed &&
            parsed->ping_s == 10 && parsed->ping_restart_s == 60, "ovpn mtu/mssfix/keepalive");
        req(parsed->reneg_sec == 1800 && parsed->reneg_bytes == 67108864ull && parsed->reneg_pkts == 50000ull &&
            parsed->explicit_exit_notify == 2 && parsed->route_nopull, "ovpn reneg/exit/nopull");
        req(parsed->pull_filters.size() == 2 && parsed->pull_filters[0].action == PullFilterAction::accept &&
            parsed->pull_filters[1].prefix == "redirect-gateway def1", "ovpn pull-filters");
        req(parsed->verify_x509_name == "CN=vpn.example.com" && parsed->verify_x509_type == "name" &&
            parsed->peer_fingerprints.size() == 1 && parsed->peer_fingerprints[0] == "AA:BB:CC:DD", "ovpn verify/fp");
        req(parsed->tls_wrap_mode == OvpnTlsWrapMode::tls_auth && parsed->inline_tls_auth.contains("deadbeef") &&
            parsed->inline_ca.contains("MIIB") && parsed->inline_cert.contains("MIIC") &&
            parsed->inline_key.contains("MIIE") && parsed->auth_user_pass &&
            parsed->inline_username == "alice" && parsed->inline_password == "hunter2", "ovpn inline blocks");

        TlsCryptV2ServerKey sk;
        std::array<std::uint8_t, kTlsCryptV2ClientKeySize> ck{};
        req(crypto::random_bytes(sk.key).has_value() && crypto::random_bytes(ck).has_value(), "ovpn v2 rng");
        auto wkc = wrap_tls_crypt_v2_client_key(sk.key, ck);
        req(wkc.has_value(), "ovpn v2 wkc");
        TlsCryptV2ClientKey ckey; ckey.client_key = ck; ckey.wrapped_key = *wkc;
        std::string v2_ovpn = "client\ndev tun\nremote vpn.example 1194\n<tls-crypt-v2>\n" +
            format_tls_crypt_v2_client_key_pem(ckey) + "</tls-crypt-v2>\n";
        auto v2_parsed = parse_ovpn(v2_ovpn);
        req(v2_parsed && v2_parsed->tls_wrap_mode == OvpnTlsWrapMode::tls_crypt_v2, "ovpn inline tls-crypt-v2");
        TlsCryptV2ClientCodec codec;
        req(codec.init_from_pem(v2_parsed->inline_tls_crypt_v2).has_value(), "ovpn tls-crypt-v2 codec init");

        req(!parse_ovpn("client\ndev tap\nremote vpn.example 1194\n").has_value(), "reject dev tap");
        req(!parse_ovpn("client\ndev tap0\nremote vpn.example 1194\n").has_value(), "reject dev tap0");
        req(!parse_ovpn("client\ndev tun\ncipher BF-CBC\n").has_value(), "reject CBC-only BF-CBC");
        req(!parse_ovpn("client\ndev tun\ncipher AES-256-CBC\n").has_value(), "reject CBC-only AES-256-CBC");
        auto mixed = parse_ovpn("client\ndev tun\ncipher AES-256-CBC\ndata-ciphers AES-256-GCM:AES-128-GCM\n");
        req(mixed && mixed->data_ciphers.size() == 2 && !mixed->warnings.empty(), "legacy cipher + AEAD warns");
        req(!parse_ovpn("client\ndev tun\ncomp-lzo\n").has_value(), "reject comp-lzo");
        req(!parse_ovpn("client\ndev tun\ncompress lz4-v2\n").has_value(), "reject compress lz4-v2");
        req(!parse_ovpn("client\ndev tun\ntls-auth a.key\ntls-crypt b.key\n").has_value(), "reject conflicting wrap");
        req(!parse_ovpn("client\ndev tun\n<ca>\n-----BEGIN CERTIFICATE-----\n").has_value(), "reject unclosed block");
    }

    inline auto run_all() -> void {
        test_aes_128_gcm_and_iv_ciphers();
        test_tls_crypt_v2_client_and_server();
        test_soft_reset_and_dual_slot_rotation();
        test_auth_token_pull_filters_mssfix_and_server();
        test_ovpn_parser();
    }
}
