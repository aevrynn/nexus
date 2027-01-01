// OpenVPN v2 crypto, tls-crypt-v2, and live soft-reset / dual-slot key_id rotation unit tests.
// Included by tests/openvpn_openconnect_unit.cpp after module imports.

namespace ovpn_v2_tests {
    using namespace ovpn;
    inline auto const& api = *relay::plugin::key_services();

    inline auto parse_push_reply(std::string_view message, std::span<PullFilter const> filters = {})
        -> std::expected<PushConfig, std::string> {
        PushConfig result;
        if (auto r = append_push_reply(api, result, message, filters); !r) return std::unexpected(std::move(r.error()));
        return result;
    }

    inline auto seal_packet(DataChannel& channel, Packet payload) -> std::optional<Bytes> {
        Bytes wire(channel.overhead() + payload.size());
        if (channel.seal_data_to(wire, payload) != wire.size()) return std::nullopt;
        return wire;
    }

    inline auto open_packet(DataChannel& channel, Packet wire, std::uint64_t now) -> std::optional<Bytes> {
        if (wire.size() < channel.overhead()) return std::nullopt;
        Bytes plaintext(wire.size() - channel.overhead());
        if (channel.open_data_to(plaintext, wire, now) != plaintext.size()) return std::nullopt;
        return plaintext;
    }


    inline auto req(bool cond, char const* msg) -> void {
        if (!cond) {
            std::cerr << "FAIL (openvpn_v2): " << msg << '\n';
            std::exit(1);
        }
    }

    inline auto make_key_material(std::uint8_t seed, bool server_role) -> KeyMaterial {
        KeyMaterial km;
        for (std::size_t i = 0; i < 32; ++i) {
            auto a = static_cast<std::uint8_t>((seed + i * 7 + 3) & 0xffu);
            auto b = static_cast<std::uint8_t>((seed + i * 11 + 91) & 0xffu);
            km.tx_key[i] = server_role ? b : a;
            km.rx_key[i] = server_role ? a : b;
        }
        for (std::size_t i = 0; i < 8; ++i) {
            auto a = static_cast<std::uint8_t>((seed + i * 5 + 17) & 0xffu);
            auto b = static_cast<std::uint8_t>((seed + i * 9 + 43) & 0xffu);
            km.tx_iv[i] = server_role ? b : a;
            km.rx_iv[i] = server_role ? a : b;
        }
        return km;
    }

    inline auto test_aes_128_gcm_and_iv_ciphers() -> void {
        auto ckm = make_key_material(0x10, false);
        auto skm = make_key_material(0x10, true);
        DataChannel cli(api), srv(api);
        req(cli.init(Cipher::aes_128_gcm, ckm, 0x123456u, 1000), "AES-128-GCM cli init");
        req(srv.init(Cipher::aes_128_gcm, skm, 0x123456u, 1000), "AES-128-GCM srv init");

        std::vector<std::uint8_t> payload{0x45, 0x00, 0x00, 0x1c, 0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4};
        auto frame = seal_packet(cli, payload);
        req(frame && frame->size() == 8 + 16 + payload.size(), "AES-128-GCM DATA_V2 wire length");
        req((*frame)[0] == static_cast<std::uint8_t>(static_cast<std::uint8_t>(Opcode::data_v2) << 3), "DATA_V2 opcode");
        req((*frame)[1] == 0x12 && (*frame)[2] == 0x34 && (*frame)[3] == 0x56, "DATA_V2 peer_id");
        auto opened = open_packet(srv, *frame, 1001);
        req(opened && *opened == payload, "AES-128-GCM decrypt match");
        req(!open_packet(srv, *frame, 1002).has_value(), "AES-128-GCM replay rejected");

        // Verify AES-128-GCM uses strictly the first 16 key bytes.
        auto skm_hi = make_key_material(0x10, true);
        for (std::size_t i = 16; i < 32; ++i) skm_hi.rx_key[i] ^= 0xffu;
        DataChannel srv_hi(api);
        req(srv_hi.init(Cipher::aes_128_gcm, skm_hi, 0x123456u, 1000), "AES-128-GCM srv_hi init");
        auto opened_hi = open_packet(srv_hi, *frame, 1003);
        req(opened_hi && *opened_hi == payload, "AES-128-GCM ignores key bytes 16..31");

        auto skm_lo = make_key_material(0x10, true);
        skm_lo.rx_key[0] ^= 0x01u;
        DataChannel srv_lo(api);
        req(srv_lo.init(Cipher::aes_128_gcm, skm_lo, 0x123456u, 1000), "AES-128-GCM srv_lo init");
        req(!open_packet(srv_lo, *frame, 1003).has_value(), "AES-128-GCM detects key byte 0 change");

        auto bad_aad = *frame;
        bad_aad[3] ^= 0x01u;
        req(!open_packet(srv_hi, bad_aad, 1004).has_value(), "AES-128-GCM tampered AAD rejected");

        req(format_iv_ciphers() == "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305", "default IV_CIPHERS");
        auto pi = build_client_peer_info({}, 1400, true);
        req(pi.contains("IV_CIPHERS=AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n") && pi.contains("IV_NCP=2\n"),
            "client peer_info includes AES-128-GCM");
        std::array<Cipher, 2> srv_pref{Cipher::aes_128_gcm, Cipher::aes_256_gcm};
        auto neg = negotiate_cipher(srv_pref, pi);
        req(neg && *neg == Cipher::aes_128_gcm, "negotiate_cipher picks AES-128-GCM");
        auto neg_ncp = negotiate_cipher(srv_pref, "IV_VER=2.4.9\nIV_NCP=2\n");
        req(neg_ncp && *neg_ncp == Cipher::aes_128_gcm, "IV_NCP=2 fallback supports AES-128-GCM");
        req(!negotiate_cipher(srv_pref, "IV_CIPHERS=AES-256-CBC:BF-CBC\n").has_value(), "CBC-only peer rejected");

        PushConfig p{};
        p.cipher = Cipher::aes_128_gcm;
        p.peer_id = 77;
        auto enc = encode_push_reply(api, p);
        req(enc.contains(",cipher AES-128-GCM"), "encode PUSH_REPLY AES-128-GCM");
        auto dec = parse_push_reply(enc);
        req(dec && dec->cipher == Cipher::aes_128_gcm && dec->peer_id == 77, "parse PUSH_REPLY AES-128-GCM");
        req(!parse_push_reply("PUSH_REPLY,cipher BF-CBC").has_value(), "reject PUSH_REPLY BF-CBC");
        req(!parse_push_reply("PUSH_REPLY,cipher AES-256-CBC").has_value(), "reject PUSH_REPLY AES-256-CBC");
    }

    inline auto test_tls_crypt_v2_client_and_server() -> void {
        TlsCryptV2ServerKey srv_key;
        req(crypto::random_bytes(srv_key.key).has_value(), "rng v2 server key");
        std::array<std::uint8_t, kTlsCryptV2ClientKeySize> cli_raw{};
        req(crypto::random_bytes(cli_raw).has_value(), "rng v2 client key");
        std::vector<std::uint8_t> meta{0x01, 'u', 's', 'e', 'r', '-', '4', '2'};

        auto wkc = wrap_tls_crypt_v2_client_key(api, srv_key.key, cli_raw, meta);
        req(wkc && wkc->size() == 32 + 256 + meta.size() + 2, "wrap WKc length");
        auto unwrapped = unwrap_tls_crypt_v2_client_key(api, srv_key.key, *wkc);
        req(unwrapped && unwrapped->client_key == cli_raw && unwrapped->metadata == meta, "unwrap WKc exact match");

        TlsCryptV2ClientKey cli_key;
        cli_key.client_key = cli_raw;
        cli_key.wrapped_key = *wkc;
        auto cli_pem = format_tls_crypt_v2_client_key_pem(cli_key);
        auto srv_pem = format_tls_crypt_v2_server_key_pem(srv_key);
        req(cli_pem.contains("-----BEGIN OpenVPN tls-crypt-v2 client key-----"), "client PEM header");
        req(srv_pem.contains("-----BEGIN OpenVPN tls-crypt-v2 server key-----"), "server PEM header");

        TlsCryptV2ClientCodec cli_codec(api);
        TlsCryptV2ServerCodec srv_codec(api);
        req(cli_codec.init_from_pem(cli_pem).has_value(), "cli v2 init_from_pem");
        req(srv_codec.init_from_pem(srv_pem).has_value(), "srv v2 init_from_pem");
        req(srv_codec.active() && !srv_codec.client_key_established(), "srv awaits V3 reset");

        auto plain_ctrl = encode_control_packet(ControlPacket{
            .opcode = Opcode::control_v1, .key_id = 0, .session_id = 0x1122334455667788ull,
            .packet_id = 1, .payload = {'H', 'E', 'L', 'L', 'O'},
        });
        req(plain_ctrl.has_value(), "encode control_v1");
        auto early_wire = cli_codec.wrap(*plain_ctrl, 1700001000u);
        req(early_wire.has_value() && !srv_codec.unwrap(*early_wire).has_value(), "srv rejects non-V3 before WKc");

        auto v3_plain = encode_control_packet(ControlPacket{
            .opcode = Opcode::control_hard_reset_client_v3, .key_id = 0,
            .session_id = 0x1122334455667788ull, .packet_id = 0,
        });
        req(v3_plain.has_value(), "encode hard_reset_client_v3");
        auto v3_wire = cli_codec.wrap(*v3_plain, 1700001001u);
        req(v3_wire && v3_wire->size() == v3_plain->size() + 8 + 32 + wkc->size(), "V3 wire carries WKc trailer");

        // Tampered WKc (tag, ciphertext, length), tampered body with valid WKc, and wrong server key must all fail cleanly.
        {
            TlsCryptV2ServerCodec probe(api);
            req(probe.init(srv_key), "probe srv init");
            auto bad_tag = *v3_wire; bad_tag[bad_tag.size() - wkc->size()] ^= 0x80u;
            req(!probe.unwrap(bad_tag).has_value() && !probe.client_key_established(), "tampered WKc tag rejected");
            auto bad_ct = *v3_wire; bad_ct[bad_ct.size() - 10] ^= 0x01u;
            req(!probe.unwrap(bad_ct).has_value() && !probe.client_key_established(), "tampered WKc ciphertext rejected");
            auto bad_len = *v3_wire; bad_len.back() ^= 0x01u;
            req(!probe.unwrap(bad_len).has_value() && !probe.client_key_established(), "tampered WKc length rejected");
            auto bad_body = *v3_wire; bad_body[20] ^= 0x40u;
            req(!probe.unwrap(bad_body).has_value() && !probe.client_key_established(), "tampered body no state poisoning");

            TlsCryptV2ServerKey wrong_srv;
            req(crypto::random_bytes(wrong_srv.key).has_value(), "rng wrong server key");
            TlsCryptV2ServerCodec wrong_probe(api);
            req(wrong_probe.init(wrong_srv) && !wrong_probe.unwrap(*v3_wire).has_value(), "wrong server key rejected");
        }

        auto srv_unwrapped_v3 = srv_codec.unwrap(*v3_wire);
        req(srv_unwrapped_v3 && *srv_unwrapped_v3 == *v3_plain && srv_codec.client_key_established() &&
            std::ranges::equal(srv_codec.client_metadata(), meta), "srv establishes derived client key + metadata");
        req(!srv_codec.unwrap(*v3_wire).has_value(), "srv rejects replayed V3 reset");

        auto s_reset_plain = encode_control_packet(ControlPacket{
            .opcode = Opcode::control_hard_reset_server_v2, .key_id = 0,
            .session_id = 0xaabbccddeeff0011ull, .acks = {0},
            .remote_session_id = 0x1122334455667788ull, .packet_id = 0,
        });
        req(s_reset_plain.has_value(), "encode server reset");
        auto s_reset_wire = srv_codec.wrap(*s_reset_plain, 1700001002u);
        req(s_reset_wire && s_reset_wire->size() == s_reset_plain->size() + 8 + 32, "server wrap has no WKc");
        auto cli_unwrapped = cli_codec.unwrap(*s_reset_wire);
        req(cli_unwrapped && *cli_unwrapped == *s_reset_plain, "cli unwraps server reset");

        auto c2s_wire = cli_codec.wrap(*plain_ctrl, 1700001003u);
        req(c2s_wire && c2s_wire->size() == plain_ctrl->size() + 8 + 32, "subsequent control_v1 omits WKc");
        auto srv_c2s = srv_codec.unwrap(*c2s_wire);
        req(srv_c2s && *srv_c2s == *plain_ctrl, "srv unwraps subsequent control_v1");

        auto wkc_plain = encode_control_packet(ControlPacket{
            .opcode = Opcode::control_wkc_v1, .key_id = 0, .session_id = 0x1122334455667788ull,
            .acks = {0}, .remote_session_id = 0xaabbccddeeff0011ull, .packet_id = 2, .payload = {'W', 'K'},
        });
        req(wkc_plain.has_value(), "encode control_wkc_v1");
        auto wkc_wire = cli_codec.wrap(*wkc_plain, 1700001004u);
        req(wkc_wire && wkc_wire->size() == wkc_plain->size() + 8 + 32 + wkc->size(), "control_wkc_v1 carries WKc");
        auto srv_wkc = srv_codec.unwrap(*wkc_wire);
        req(srv_wkc && *srv_wkc == *wkc_plain, "srv unwraps control_wkc_v1 after establishment");
    }

    inline auto test_soft_reset_and_dual_slot_rotation() -> void {
        auto km0_c = make_key_material(0x20, false);
        auto km0_s = make_key_material(0x20, true);
        DataChannel cli(api), srv(api);
        req(cli.init(Cipher::aes_256_gcm, km0_c, 9, 1000), "dc0 cli init");
        req(srv.init(Cipher::aes_256_gcm, km0_s, 9, 1000), "dc0 srv init");

        cli.set_renegotiation_policy({.interval_ms = 5000, .max_bytes = 0, .max_packets = 0, .transition_window_ms = 4000});
        req(!cli.needs_renegotiation(5999) && cli.needs_renegotiation(6000), "interval trigger");

        cli.set_renegotiation_policy({.interval_ms = 0, .max_bytes = 60, .max_packets = 0, .transition_window_ms = 4000});
        auto p_inflight = seal_packet(cli, std::array<std::uint8_t, 20>{1, 2, 3, 4});
        req(p_inflight.has_value() && !cli.needs_renegotiation(2000), "below byte threshold");
        auto p_trigger = seal_packet(cli, std::array<std::uint8_t, 20>{5, 6, 7, 8});
        req(p_trigger.has_value() && cli.needs_renegotiation(2000), "byte threshold triggers renegotiation");

        srv.set_renegotiation_policy({.interval_ms = 0, .max_bytes = 0, .max_packets = 2, .transition_window_ms = 4000});
        req(open_packet(srv, *p_trigger, 2000).has_value() && !srv.needs_renegotiation(2000), "1 packet below threshold");

        ControlChannel cc(0x1111ull, false), sc(0x2222ull, true);
        req(sc.on_packet(cc.begin_client_reset(1000)).has_value(), "srv hard reset");
        req(cc.on_packet(sc.make_server_reset(1000)).has_value(), "cli hard reset");
        req(cc.should_trigger_soft_reset(cli, 2000), "ctrl detects dc renegotiation trigger");

        auto sr_pkt = cc.begin_next_soft_reset(2000);
        req(sr_pkt && sr_pkt->opcode == Opcode::control_soft_reset_v1 && sr_pkt->key_id == 1 && sr_pkt->packet_id == 0,
            "client emits soft_reset key_id=1");
        auto sr_wire = encode_control_packet(*sr_pkt);
        auto sr_dec = sr_wire ? decode_control_packet(*sr_wire) : std::unexpected(std::string("enc"));
        req(sr_dec && sr_dec->opcode == Opcode::control_soft_reset_v1 && sr_dec->key_id == 1, "wire soft_reset");
        req(sc.on_packet(*sr_dec).has_value() && sc.consume_peer_soft_reset() == 1 && sc.key_id() == 1, "srv soft_reset");
        auto sr_reply = sc.make_soft_reset_reply(2010);
        req(sr_reply && cc.on_packet(*sr_reply).has_value(), "cli processes soft_reset reply");

        std::vector<ControlPacket> tls1;
        req(cc.enqueue_tls_bytes(std::array<std::uint8_t, 4>{'R', 'E', 'K', 'Y'}, 2020,
            [&](ControlPacket const& frame) { tls1.push_back(frame); return true; }), "queue rekey TLS record");
        req(tls1.size() == 1 && tls1[0].key_id == 1 && tls1[0].packet_id == 1, "rekey TLS bytes tagged key_id=1");
        ControlPacket stale0{.opcode = Opcode::control_v1, .key_id = 0, .session_id = 0x1111ull, .packet_id = 99, .payload = {0x99}};
        auto stale_res = sc.on_packet(stale0);
        req(stale_res && stale_res->empty(), "stale key_id=0 control packet ignored");
        auto delivered = sc.on_packet(tls1[0]);
        req(delivered && *delivered == std::vector<std::uint8_t>{'R', 'E', 'K', 'Y'}, "key_id=1 TLS bytes delivered");
        cc.complete_soft_reset();
        sc.complete_soft_reset();

        auto km1_c = make_key_material(0x40, false);
        auto km1_s = make_key_material(0x40, true);
        req(cli.stage_key(Cipher::aes_128_gcm, km1_c, 1) && cli.promote_staged_key(2100), "cli rotate key_id=1");
        req(srv.stage_key(Cipher::aes_128_gcm, km1_s, 1) && srv.promote_staged_key(2100), "srv rotate key_id=1");
        req(srv.active_key_id() == 1 && srv.grace_deadline() == 6100, "srv dual-slot active=1 grace=0");

        auto p_new = seal_packet(cli, std::array<std::uint8_t, 4>{'N', 'E', 'W', '1'});
        req(p_new.has_value() && ((*p_new)[0] & 0x07u) == 1, "new packet encrypted under key_id=1");
        auto dec_new = open_packet(srv, *p_new, 2200);
        req(dec_new && *dec_new == std::vector<std::uint8_t>{'N', 'E', 'W', '1'}, "srv decrypts key_id=1");
        auto dec_old = open_packet(srv, *p_inflight, 3000);
        req(dec_old && dec_old->size() == 20 && (*dec_old)[0] == 1, "srv decrypts in-flight key_id=0 during grace window");
        req(!open_packet(srv, *p_inflight, 3001).has_value(), "grace slot rejects replay");

        auto p_old_late = [&]() {
            DataChannel tmp(api);
            req(tmp.init(Cipher::aes_256_gcm, km0_c, 9, 1000), "tmp key0");
            req(seal_packet(tmp, std::array<std::uint8_t, 2>{1, 1}).has_value(), "bump 1");
            req(seal_packet(tmp, std::array<std::uint8_t, 2>{2, 2}).has_value(), "bump 2");
            auto frame = seal_packet(tmp, std::array<std::uint8_t, 2>{3, 3});
            req(frame.has_value(), "third delayed packet sealed");
            return *frame;
        }();
        req(!open_packet(srv, p_old_late, 6100).has_value() && srv.grace_deadline() == ovpn::never, "grace slot expired after window");
        auto p_new2 = seal_packet(cli, std::array<std::uint8_t, 4>{'O', 'K', '2', '!'});
        req(p_new2 && open_packet(srv, *p_new2, 6200).has_value(), "active key_id=1 unaffected by grace expiry");

        // Full key_id wrapping 1 -> 2 -> ... -> 7 -> 1 -> 2 with server-initiated soft reset & stage/promote.
        srv.set_renegotiation_policy({.interval_ms = 0, .transition_window_ms = 1000});
        cli.set_renegotiation_policy({.interval_ms = 0, .transition_window_ms = 1000});
        std::uint8_t expected = 1;
        for (int step = 0; step < 8; ++step) {
            std::uint8_t next = next_key_id(expected);
            auto t = 7000ull + static_cast<std::uint64_t>(step) * 100ull;
            auto sr_s = sc.begin_next_soft_reset(t);
            req(sr_s && sr_s->key_id == next, "server soft_reset next key_id");
            req(cc.on_packet(*sr_s).has_value() && cc.consume_peer_soft_reset() == next, "cli accepts server soft_reset");
            auto rep = cc.make_soft_reset_reply(t + 20);
            req(rep && sc.on_packet(*rep).has_value(), "soft_reset reply");
            cc.complete_soft_reset();
            sc.complete_soft_reset();

            auto kc = make_key_material(static_cast<std::uint8_t>(0x60 + step), false);
            auto ks = make_key_material(static_cast<std::uint8_t>(0x60 + step), true);
            req(srv.stage_key(Cipher::chacha20_poly1305, ks, next) && srv.staged_key_id() == next, "srv stage_key");
            req(cli.stage_key(Cipher::chacha20_poly1305, kc, next) && cli.promote_staged_key(t + 40), "cli rotate wrap");
            auto staged_pkt = seal_packet(cli, std::array<std::uint8_t, 2>{0xaa, next});
            req(staged_pkt && open_packet(srv, *staged_pkt, t + 45).has_value(), "srv decrypts staged key before promote");
            req(srv.promote_staged_key(t + 50) && srv.active_key_id() == next, "srv promote_staged_key");
            expected = next;
        }
        req(expected == 2, "key_id wrapped cleanly 1..7->1->2");

        // Stale delayed soft-reset from retired key_id=1 must not regress active key_id=2!
        ControlPacket stale_sr{
            .opcode = Opcode::control_soft_reset_v1, .key_id = 1, .session_id = 0x2222ull,
            .remote_session_id = 0x1111ull, .packet_id = 0,
        };
        auto stale_sr_res = cc.on_packet(stale_sr);
        req(stale_sr_res && stale_sr_res->empty() && cc.key_id() == 2 && !cc.consume_peer_soft_reset().has_value(),
            "stale soft_reset key_id=1 ignored without regressing key_id=2");

        // Zero-alloc DataChannel::seal_data_to / open_data_to parity, empty, jumbo (>4096B), undersized, and replay wipe.
        for (auto cipher : {Cipher::aes_128_gcm, Cipher::aes_256_gcm, Cipher::chacha20_poly1305}) {
            auto ckm = make_key_material(0x91, false);
            auto skm = make_key_material(0x91, true);
            DataChannel tx_dc(api), rx_dc(api);
            auto key0c = make_key_material(0x81, false);
            auto key0s = make_key_material(0x81, true);
            req(tx_dc.init(cipher, key0c, 0x00abcdefu, 990) && rx_dc.init(cipher, key0s, 0x00abcdefu, 990) &&
                tx_dc.stage_key(cipher, ckm, 3) && rx_dc.stage_key(cipher, skm, 3) &&
                tx_dc.promote_staged_key(1000) && rx_dc.promote_staged_key(1000), "key 3 installation");
            std::uint32_t next_packet = 1;
            for (std::size_t sz : {std::size_t{0}, std::size_t{17}, std::size_t{1400}, std::size_t{5000}}) {
                std::vector<std::uint8_t> plain(sz);
                for (std::size_t i = 0; i < sz; ++i) plain[i] = static_cast<std::uint8_t>((i * 29u + sz) & 0xffu);
                std::vector<std::uint8_t> small_out(sz + kDataV2Overhead - 1u);
                req(!tx_dc.seal_data_to(small_out, plain).has_value(), "undersized seal_data_to rejected");

                std::vector<std::uint8_t> wire(sz + kDataV2Overhead);
                auto wn = tx_dc.seal_data_to(wire, plain);
                req(wn && *wn == wire.size(), "seal_data_to exact wire length");
                req((wire.front() & 7u) == 3 && read_be<std::uint32_t>(Packet(wire).subspan(4)) == next_packet++,
                    "undersized buffer does not consume a packet ID");
                auto bad_tag = wire;
                bad_tag[8] ^= 0x80;
                Bytes rejected(sz, 0xcc);
                req(!rx_dc.open_data_to(rejected, bad_tag, 1010) &&
                    std::ranges::all_of(rejected, [](auto b) { return b == 0; }),
                    "detached tag failure cleans output and preserves the replay window");
                if (sz > 0) {
                    std::vector<std::uint8_t> tiny_plain(sz - 1u);
                    req(!rx_dc.open_data_to(tiny_plain, wire, 1010).has_value(), "undersized open_data_to rejected");
                }
                std::vector<std::uint8_t> opened(sz, 0xee);
                auto on = rx_dc.open_data_to(opened, wire, 1010);
                req(on && *on == sz && opened == plain, "open_data_to exact roundtrip");
                std::vector<std::uint8_t> replay_buf(sz, 0xaa);
                req(!rx_dc.open_data_to(replay_buf, wire, 1011).has_value(), "open_data_to rejects replay");
                req(std::ranges::all_of(replay_buf, [](std::uint8_t b) { return b == 0; }), "replay rejection cleanses dst");
            }
        }

        // OpenVPN P_DATA_V1 fallback (no peer-id): 1B (6<<3)|kid + 4B pkt_id + 16B tag + ct (4B pkt_id AAD).
        for (auto cipher : {Cipher::aes_128_gcm, Cipher::aes_256_gcm, Cipher::chacha20_poly1305}) {
            auto ckm = make_key_material(0xa5, false);
            auto skm = make_key_material(0xa5, true);
            DataChannel tx_v1(api), rx_v1(api);
            req(tx_v1.init(cipher, make_key_material(0x25, false), std::nullopt, 990) &&
                rx_v1.init(cipher, make_key_material(0x25, true), std::nullopt, 990) &&
                tx_v1.stage_key(cipher, ckm, 2) && rx_v1.stage_key(cipher, skm, 2) &&
                tx_v1.promote_staged_key(1000) && rx_v1.promote_staged_key(1000), "v1 key 2 installation");
            req(tx_v1.overhead() == kDataV1Overhead && kDataV1Overhead == 21u, "v1 overhead=21");
            std::vector<std::uint8_t> msg{0x45, 0x00, 0x00, 0x1c, 0xde, 0xad, 0xbe, 0xef};
            auto sealed = seal_packet(tx_v1, msg);
            req(sealed && sealed->size() == msg.size() + kDataV1Overhead, "seal_data v1 size");
            req((*sealed)[0] == static_cast<std::uint8_t>((static_cast<std::uint8_t>(Opcode::data_v1) << 3) | 2u), "v1 opcode+kid");
            auto bad_aad = *sealed;
            bad_aad[4] ^= 0x01u; // tamper packet_id AAD
            req(!open_packet(rx_v1, bad_aad, 1005).has_value(), "v1 tampered packet_id rejected");
            auto opened = open_packet(rx_v1, *sealed, 1005);
            req(opened && *opened == msg, "v1 roundtrip exact");
            req(!open_packet(rx_v1, *sealed, 1006).has_value(), "v1 replay rejected");
        }
    }
}
