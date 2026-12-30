import std;
import crypto;
import shadowtls.v3;
import shadowtls.codec;

namespace st = shadowtls;
namespace c = ::crypto;

namespace {
    auto make_client_hello(std::string_view password, std::span<std::uint8_t const, 28> random28,
                           std::string_view sni = {}) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> body;
        body.push_back(st::tls_handshake_client_hello);
        body.push_back(0); body.push_back(0); body.push_back(0); // handshake length filled below
        body.push_back(0x03); body.push_back(0x03);               // TLS 1.2 legacy version
        for (std::uint8_t i = 0; i < 32; ++i) body.push_back(static_cast<std::uint8_t>(0x10 + i));
        body.push_back(32);                                       // session_id length = 32
        body.resize(body.size() + 32, 0);
        // cipher_suites (2 bytes + 1 suite) + compression (1 + 1)
        body.insert(body.end(), {0x00, 0x02, 0x13, 0x01, 0x01, 0x00});
        std::vector<std::uint8_t> exts;
        if (!sni.empty()) {
            // Put a dummy grease/supported_versions ext before SNI to test extension walking.
            exts.insert(exts.end(), {0x00, 43, 0x00, 0x03, 0x02, 0x03, 0x04});
            auto const nl = static_cast<std::uint16_t>(sni.size());
            auto const ll = static_cast<std::uint16_t>(3 + nl);
            auto const el = static_cast<std::uint16_t>(2 + ll);
            exts.insert(exts.end(), {0x00, 0x00, static_cast<std::uint8_t>(el >> 8), static_cast<std::uint8_t>(el),
                                     static_cast<std::uint8_t>(ll >> 8), static_cast<std::uint8_t>(ll),
                                     0x00, static_cast<std::uint8_t>(nl >> 8), static_cast<std::uint8_t>(nl)});
            exts.insert(exts.end(), sni.begin(), sni.end());
        }
        body.push_back(static_cast<std::uint8_t>(exts.size() >> 8));
        body.push_back(static_cast<std::uint8_t>(exts.size()));
        body.insert(body.end(), exts.begin(), exts.end());
        std::size_t hs_len = body.size() - 4;
        body[1] = static_cast<std::uint8_t>(hs_len >> 16);
        body[2] = static_cast<std::uint8_t>(hs_len >> 8);
        body[3] = static_cast<std::uint8_t>(hs_len);
        if (!st::stamp_client_hello_session_id(password, body, random28)) throw std::runtime_error("stamp failed");
        std::vector<std::uint8_t> record{st::tls_record_handshake, 0x03, 0x01,
                                         static_cast<std::uint8_t>(body.size() >> 8),
                                         static_cast<std::uint8_t>(body.size())};
        record.insert(record.end(), body.begin(), body.end());
        return record;
    }

    auto make_server_hello(std::span<std::uint8_t const, 32> server_random, bool tls13, bool include_key_share = true) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> body;
        body.push_back(st::tls_handshake_server_hello);
        body.push_back(0); body.push_back(0); body.push_back(0);
        body.push_back(0x03); body.push_back(0x03);
        body.insert(body.end(), server_random.begin(), server_random.end());
        body.push_back(4);
        body.insert(body.end(), {0xaa, 0xbb, 0xcc, 0xdd});
        body.insert(body.end(), {0x13, 0x01, 0x00}); // TLS_AES_128_GCM_SHA256 + no compression
        if (tls13 && include_key_share) {
            body.insert(body.end(), {0x00, 46, 0x00, 43, 0x00, 0x02, 0x03, 0x04, 0x00, 51, 0x00, 36, 0x00, 0x1d, 0x00, 32});
            body.resize(body.size() + 32, 0x42);
        } else if (tls13) {
            body.insert(body.end(), {0x00, 0x06, 0x00, 43, 0x00, 0x02, 0x03, 0x04});
        } else {
            body.insert(body.end(), {0x00, 0x06, 0x00, 43, 0x00, 0x02, 0x03, 0x03});
        }
        std::size_t hs_len = body.size() - 4;
        body[1] = static_cast<std::uint8_t>(hs_len >> 16);
        body[2] = static_cast<std::uint8_t>(hs_len >> 8);
        body[3] = static_cast<std::uint8_t>(hs_len);
        std::vector<std::uint8_t> record{st::tls_record_handshake, 0x03, 0x03,
                                         static_cast<std::uint8_t>(body.size() >> 8),
                                         static_cast<std::uint8_t>(body.size())};
        record.insert(record.end(), body.begin(), body.end());
        return record;
    }

    auto frame_records(std::span<std::uint8_t const> stream) -> std::vector<std::vector<std::uint8_t>> {
        st::TlsRecordReader reader;
        std::vector<std::vector<std::uint8_t>> out;
        std::size_t offset = 0;
        while (offset < stream.size()) {
            auto step = reader.feed(stream.subspan(offset, std::min<std::size_t>(7, stream.size() - offset)));
            offset += step.consumed;
            if (step.status == st::RecordStatus::complete) {
                out.emplace_back(step.record.begin(), step.record.end());
                reader.consume();
            } else if (step.status != st::RecordStatus::incomplete) {
                throw std::runtime_error("unexpected record reader error");
            }
        }
        if (reader.pending()) throw std::runtime_error("trailing partial record");
        return out;
    }
}

int main() {
    constexpr std::string_view pass = "shadowtls-v3-secret";
    std::array<std::uint8_t, 28> random28{};
    for (std::size_t i = 0; i < random28.size(); ++i) random28[i] = static_cast<std::uint8_t>(i + 1);

    // 1. ClientHello tagging & verification across multiple users.
    auto ch = make_client_hello(pass, random28);
    std::array<std::string_view, 2> passwords{"wrong-user", pass};
    auto matched = st::verify_client_hello(ch, passwords);
    if (!matched || *matched != 1) return 1;
    auto tampered_ch = ch;
    tampered_ch.back() ^= 0xff;
    if (st::verify_client_hello(tampered_ch, passwords).has_value()) return 2;

    // 2. ServerHello TLS 1.3 vs TLS 1.2 detection and ServerRandom extraction.
    std::array<std::uint8_t, 32> server_random{};
    for (std::size_t i = 0; i < server_random.size(); ++i) server_random[i] = static_cast<std::uint8_t>(0xa0 + i);
    auto sh13 = make_server_hello(server_random, true);
    auto sh12 = make_server_hello(server_random, false);
    if (!st::is_server_hello_tls13(sh13) || st::is_server_hello_tls13(sh12)) return 3;
    auto extracted = st::extract_server_random(sh13);
    if (!extracted || *extracted != server_random) return 4;

    // 3. Handshake relay ApplicationData masking/unmasking + client ignore on cutover.
    auto masker = st::ServerHandshakeMasker::create(pass, server_random);
    auto unmasker = st::ClientHandshakeUnmasker::create(pass, server_random);
    if (!masker || !unmasker) return 5;
    std::vector<std::uint8_t> real_server_app{st::tls_record_application_data, 3, 3, 0, 5, 10, 20, 30, 40, 50};
    auto masked = masker->mask_record(real_server_app);
    if (!masked || masked->size() != real_server_app.size() + st::hmac_tag_size) return 6;
    auto unmasked = unmasker->unmask_record(*masked);
    if (!unmasked || *unmasked != real_server_app) return 7;

    // 4. Cutover and bidirectional chained HMAC VerifiedStream roundtrip (incl. >16 KiB multi-record).
    if (!st::filter_codec()) return 90;
    auto client_stream = st::VerifiedStream::create(st::StreamRole::client, pass, server_random, std::move(*unmasker).take_hmac(), false);
    auto server_stream = st::VerifiedStream::create(st::StreamRole::server, pass, server_random, {}, true);
    if (!client_stream || !server_stream) return 8;

    // Leftover server handshake record arrives at client after cutover -> ignored cleanly.
    auto masked2 = masker->mask_record(real_server_app);
    if (!masked2) return 9;
    auto ignored = client_stream->decode(*masked2);
    if (ignored.status != st::VerifiedStream::DecodeStatus::ignored_handshake) return 10;

    // Server still receives real client TLS handshake ApplicationData before client tunnel cutover.
    std::vector<std::uint8_t> real_client_hs_app{st::tls_record_application_data, 3, 3, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8};
    if (server_stream->accept_cutover_record(real_client_hs_app).status !=
        st::VerifiedStream::DecodeStatus::ignored_handshake) return 11;

    // Client sends first >16 KiB payload to verify chunking + chained HMAC + server cutover detection.
    std::vector<std::uint8_t> big_req(20000);
    for (std::size_t i = 0; i < big_req.size(); ++i) big_req[i] = static_cast<std::uint8_t>(i * 7 + 3);
    auto encoded_req = client_stream->encode(big_req);
    if (!encoded_req) return 12;
    auto req_records = frame_records(*encoded_req);
    if (req_records.size() != 2) return 13;

    std::vector<std::uint8_t> received_req;
    auto malformed = req_records[0];
    malformed[4] ^= 1;
    if (server_stream->accept_cutover_record(malformed).status != st::VerifiedStream::DecodeStatus::ignored_handshake)
        return 91;
    auto first = server_stream->accept_cutover_record(req_records[0]);
    if (first.status != st::VerifiedStream::DecodeStatus::payload) return 14;
    received_req.insert(received_req.end(), first.payload.begin(), first.payload.end());
    malformed = req_records[1];
    malformed[4] ^= 1;
    if (server_stream->decode(malformed).status != st::VerifiedStream::DecodeStatus::malformed) return 92;
    auto second = server_stream->decode(req_records[1]);
    if (second.status != st::VerifiedStream::DecodeStatus::payload) return 15;
    received_req.insert(received_req.end(), second.payload.begin(), second.payload.end());
    if (received_req != big_req) return 16;

    // Server sends reply back to client (client automatically drops hmac_ignore upon valid verify frame).
    std::vector<std::uint8_t> resp{0x48, 0x54, 0x54, 0x50, 0x2f, 0x31};
    auto encoded_resp = server_stream->encode(resp);
    if (!encoded_resp) return 17;
    auto resp_records = frame_records(*encoded_resp);
    if (resp_records.size() != 1) return 18;
    auto decoded_resp = client_stream->decode(resp_records[0]);
    if (decoded_resp.status != st::VerifiedStream::DecodeStatus::payload ||
        !std::ranges::equal(decoded_resp.payload, resp)) return 19;

    // Corrupted payload must fail authentication; alert record encodes validly.
    auto bad_record = resp_records[0];
    bad_record.back() ^= 1;
    if (client_stream->decode(bad_record).status != st::VerifiedStream::DecodeStatus::auth_failed) return 20;
    auto alert = st::encode_alert_record();
    if (!alert || (*alert)[0] != st::tls_record_alert ||
        client_stream->decode(*alert).status != st::VerifiedStream::DecodeStatus::alert_closed) return 21;

    // 5. ClientHello SNI extraction, wildcard-sni SSRF validation, and handshake target selection.
    if (st::extract_client_hello_sni(ch).has_value()) return 22;
    auto ch_sni = make_client_hello(pass, random28, "API.Example.COM");
    auto got_sni = st::extract_client_hello_sni(ch_sni);
    if (!got_sni || *got_sni != "api.example.com") return 23;
    auto trunc_sni = ch_sni;
    trunc_sni.pop_back();
    if (st::extract_client_hello_sni(trunc_sni).has_value()) return 24;

    if (!st::valid_wildcard_sni_host("www.example.com") || !st::valid_wildcard_sni_host("sub-1.cdn.example.org"))
        return 25;
    for (std::string_view bad : {
        "", "localhost", "foo.localhost", "printer.local", "box.localdomain", "meta.internal",
        "gw.home.arpa", "1.0.0.127.in-addr.arpa", "127.0.0.1", "169.254.169.254", "10.0.0.1",
        "0177.0.0.1", "::1", "[::1]", ".example.com", "example.com.", "a..b.com", "-a.com", "a-.com",
        "bad_host.com", "singlelabel"
    }) {
        if (st::valid_wildcard_sni_host(bad)) return 26;
    }

    std::array<st::SniHandshakeEntry, 2> sni_map{{
        {"api.example.com", "127.0.0.1", 9444},
        {"cdn.example.com", "127.0.0.1", 9445},
    }};
    // Explicit SNI map always wins (authed or unauthed).
    auto t1 = st::select_handshake_target("API.Example.COM", false, "default.test", 443, sni_map, st::WildcardSniMode::off);
    if (t1 != st::HandshakeEndpoint{"127.0.0.1", 9444, false}) return 27;
    // wildcard-sni "authed": allows authed public SNI, denies unauthed -> default.
    auto t2 = st::select_handshake_target("other.example.com", true, "default.test", 443, sni_map, st::WildcardSniMode::authed);
    if (t2 != st::HandshakeEndpoint{"other.example.com", 443, true}) return 28;
    auto t3 = st::select_handshake_target("other.example.com", false, "default.test", 443, sni_map, st::WildcardSniMode::authed);
    if (t3 != st::HandshakeEndpoint{"default.test", 443, false}) return 29;
    // wildcard-sni "all": allows unauthed public SNI, rejects SSRF SNI -> default.
    auto t4 = st::select_handshake_target("other.example.com", false, "default.test", 8443, sni_map, st::WildcardSniMode::all);
    if (t4 != st::HandshakeEndpoint{"other.example.com", 8443, true}) return 30;
    auto t5 = st::select_handshake_target("169.254.169.254", true, "default.test", 8443, sni_map, st::WildcardSniMode::all);
    if (t5 != st::HandshakeEndpoint{"default.test", 8443, false}) return 31;
    auto t6 = st::select_handshake_target("redis.local", true, "default.test", 8443, sni_map, st::WildcardSniMode::all);
    if (t6 != st::HandshakeEndpoint{"default.test", 8443, false}) return 32;

    // 6. IP-level SSRF checks (IPv4 + IPv6 incl. fec0::/10 site-local & 64:ff9b::/96 NAT64 embedded private IPv4).
    if (!st::is_blocked_wildcard_ipv4({127, 0, 0, 1}) || !st::is_blocked_wildcard_ipv4({169, 254, 169, 254}) ||
        !st::is_blocked_wildcard_ipv4({10, 0, 0, 1}) || !st::is_blocked_wildcard_ipv4({100, 64, 0, 1}) ||
        st::is_blocked_wildcard_ipv4({1, 1, 1, 1}) || st::is_blocked_wildcard_ipv4({93, 184, 216, 34}))
        return 33;
    auto mk6 = [](std::array<std::uint8_t, 16> a) { return a; };
    if (!st::is_blocked_wildcard_ipv6(mk6({0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0})) ||       // ::
        !st::is_blocked_wildcard_ipv6(mk6({0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1})) ||       // ::1
        !st::is_blocked_wildcard_ipv6(mk6({0xfe,0x80,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1})) || // fe80::1
        !st::is_blocked_wildcard_ipv6(mk6({0xfe,0xc0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1})) || // fec0::1 (site-local)
        !st::is_blocked_wildcard_ipv6(mk6({0xfe,0xff,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1})) || // fec0::/10 upper bound
        !st::is_blocked_wildcard_ipv6(mk6({0xfd,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1})) ||    // fc00::/7 ULA
        !st::is_blocked_wildcard_ipv6(mk6({0,0,0,0, 0,0,0,0, 0,0,0xff,0xff, 127,0,0,1})) ||          // ::ffff:127.0.0.1
        !st::is_blocked_wildcard_ipv6(mk6({0,0x64,0xff,0x9b, 0,0,0,0, 0,0,0,0, 127,0,0,1})) ||       // 64:ff9b::127.0.0.1
        !st::is_blocked_wildcard_ipv6(mk6({0,0x64,0xff,0x9b, 0,0,0,0, 0,0,0,0, 169,254,169,254})) || // 64:ff9b::169.254.169.254
        !st::is_blocked_wildcard_ipv6(mk6({0,0x64,0xff,0x9b, 0,0,0,0, 0,0,0,0, 10,0,0,1})) ||        // 64:ff9b::10.0.0.1
        !st::is_blocked_wildcard_ipv6(mk6({0,0x64,0xff,0x9b, 0,1,0,0, 0,0,0,0, 1,1,1,1})))           // 64:ff9b:1::/48 local NAT64
        return 34;
    if (st::is_blocked_wildcard_ipv6(mk6({0x26,0x06,0x47,0x00, 0x47,0x00,0,0, 0,0,0,0, 0,0,0x11,0x11})) ||
        st::is_blocked_wildcard_ipv6(mk6({0,0,0,0, 0,0,0,0, 0,0,0xff,0xff, 1,1,1,1})) ||
        st::is_blocked_wildcard_ipv6(mk6({0,0x64,0xff,0x9b, 0,0,0,0, 0,0,0,0, 1,1,1,1})))            // 64:ff9b::1.1.1.1 (public)
        return 35;

    // 7. ServerHello record-length & handshake-length bounds (coalesced handshake messages & malformed lengths).
    {
        // TLS 1.2 ServerHello with NO extensions coalesced with a trailing handshake message whose bytes mimic ext 43=0x0304.
        std::vector<std::uint8_t> sh12_body{st::tls_handshake_server_hello, 0, 0, 0, 0x03, 0x03};
        sh12_body.insert(sh12_body.end(), server_random.begin(), server_random.end());
        sh12_body.push_back(4);
        sh12_body.insert(sh12_body.end(), {0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x2f, 0x00});
        std::size_t const sh12_hs_len = sh12_body.size() - 4;
        sh12_body[1] = static_cast<std::uint8_t>(sh12_hs_len >> 16);
        sh12_body[2] = static_cast<std::uint8_t>(sh12_hs_len >> 8);
        sh12_body[3] = static_cast<std::uint8_t>(sh12_hs_len);
        std::vector<std::uint8_t> fake_tail{0x00, 0x06, 0x00, 43, 0x00, 0x02, 0x03, 0x04};
        std::size_t const total_len = sh12_body.size() + fake_tail.size();
        std::vector<std::uint8_t> coalesced12{st::tls_record_handshake, 0x03, 0x03,
            static_cast<std::uint8_t>(total_len >> 8), static_cast<std::uint8_t>(total_len)};
        coalesced12.insert(coalesced12.end(), sh12_body.begin(), sh12_body.end());
        coalesced12.insert(coalesced12.end(), fake_tail.begin(), fake_tail.end());
        if (st::is_server_hello_tls13(coalesced12)) return 36;
        auto got_rnd = st::extract_server_random(coalesced12);
        if (!got_rnd || *got_rnd != server_random) return 37;

        // TLS 1.3 ServerHello coalesced with a trailing handshake message in the same TLS record.
        auto coalesced13 = sh13;
        coalesced13.insert(coalesced13.end(), {0x0b, 0x00, 0x00, 0x02, 0x00, 0x00});
        std::size_t const c13_len = coalesced13.size() - st::tls_header_size;
        coalesced13[3] = static_cast<std::uint8_t>(c13_len >> 8);
        coalesced13[4] = static_cast<std::uint8_t>(c13_len);
        if (!st::is_server_hello_tls13(coalesced13) || st::extract_server_random(coalesced13) != server_random) return 38;

        // Oversized TLS record length or handshake length must be rejected.
        auto bad_rec_len = sh13; bad_rec_len[4] += 1;
        if (st::extract_server_random(bad_rec_len).has_value() || st::is_server_hello_tls13(bad_rec_len)) return 39;
        auto bad_hs_len = sh13; bad_hs_len[8] += 1;
        if (st::extract_server_random(bad_hs_len).has_value() || st::is_server_hello_tls13(bad_hs_len)) return 40;
        auto short_hs = sh13; short_hs[6] = 0; short_hs[7] = 0; short_hs[8] = 20;
        if (st::extract_server_random(short_hs).has_value() || st::is_server_hello_tls13(short_hs)) return 41;
    }

    // 8. Fragmented ServerHello reassembly, HRR skipping, and strict full-extension validation.
    {
        auto wrap_hs = [](std::span<std::uint8_t const> frag) {
            std::vector<std::uint8_t> rec{st::tls_record_handshake, 0x03, 0x03,
                static_cast<std::uint8_t>(frag.size() >> 8), static_cast<std::uint8_t>(frag.size())};
            rec.insert(rec.end(), frag.begin(), frag.end());
            return rec;
        };
        auto sh13_body = std::span(sh13).subspan(st::tls_header_size);
        st::ServerHelloAssembler frag_asm;
        auto [s1, i1] = frag_asm.feed_record(wrap_hs(sh13_body.first(2)));
        auto [s2, i2] = frag_asm.feed_record(wrap_hs(sh13_body.subspan(2, 20)));
        auto [s3, i3] = frag_asm.feed_record(wrap_hs(sh13_body.subspan(22)));
        if (s1 != st::ServerHelloStatus::incomplete || s2 != st::ServerHelloStatus::incomplete ||
            s3 != st::ServerHelloStatus::complete || !i3 || i3->server_random != server_random || !i3->is_tls13)
            return 42;

        // HelloRetryRequest reports distinct hello_retry_request status, then ServerHello2 returns complete.
        static constexpr std::array<std::uint8_t, 32> kHrr{
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
            0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
        };
        auto hrr_no_change = make_server_hello(kHrr, true, false); // only supported_versions, no cookie or key_share -> malformed!
        if (st::parse_server_hello_handshake(std::span(hrr_no_change).subspan(st::tls_header_size)).has_value()) return 49;
        // Final TLS 1.3 ServerHello without key_share or pre_shared_key must be rejected per RFC 8446 §4.1.3.
        auto sh13_no_key = make_server_hello(server_random, true, false);
        if (st::parse_server_hello_handshake(std::span(sh13_no_key).subspan(st::tls_header_size)).has_value()) return 55;
        // Valid RFC 8446 HRR with supported_versions + key_share(secp256r1).
        std::vector<std::uint8_t> hrr_body(hrr_no_change.begin() + st::tls_header_size, hrr_no_change.end());
        hrr_body.insert(hrr_body.end(), {0x00, 51, 0x00, 0x02, 0x00, 0x17});
        hrr_body[hrr_body.size() - 14] = 0; hrr_body[hrr_body.size() - 13] = 12;
        std::size_t const hrr_hs_len = hrr_body.size() - 4;
        hrr_body[1] = static_cast<std::uint8_t>(hrr_hs_len >> 16);
        hrr_body[2] = static_cast<std::uint8_t>(hrr_hs_len >> 8);
        hrr_body[3] = static_cast<std::uint8_t>(hrr_hs_len);
        st::ServerHelloAssembler hrr_asm;
        auto [hs1, hi1] = hrr_asm.feed_record(wrap_hs(hrr_body));
        auto [hs2, hi2] = hrr_asm.feed_record(sh13);
        if (hs1 != st::ServerHelloStatus::hello_retry_request || !hi1 || !hi1->is_tls13 ||
            hs2 != st::ServerHelloStatus::complete || !hi2 || hi2->server_random != server_random || !hi2->is_tls13)
            return 43;

        // TLS 1.3 ServerHello with non-zero legacy_compression_method or bad legacy_version must be rejected.
        std::vector<std::uint8_t> bad_comp(sh13_body.begin(), sh13_body.end());
        bad_comp[39 + 4 + 2] = 0x01; // legacy_compression_method != 0
        if (st::parse_server_hello_handshake(bad_comp).has_value()) return 50;
        std::vector<std::uint8_t> bad_ver(sh13_body.begin(), sh13_body.end());
        bad_ver[5] = 0x01; // legacy_version = 0x0301 != 0x0303
        if (st::parse_server_hello_handshake(bad_ver).has_value()) return 51;

        // Valid TLS 1.2 ServerHello returns complete with is_tls13=false (distinct from malformed).
        st::ServerHelloAssembler sh12_asm;
        auto [s12, i12] = sh12_asm.feed_record(sh12);
        if (s12 != st::ServerHelloStatus::complete || !i12 || i12->is_tls13 || i12->server_random != server_random)
            return 46;

        // Duplicate supported_versions (ext 43), duplicate key_share (ext 51), and truncated trailing extension all rejected.
        auto append_exts_to = [&](std::span<std::uint8_t const> base, std::initializer_list<std::uint8_t> extra) {
            std::vector<std::uint8_t> out(base.begin(), base.end());
            out.insert(out.end(), extra.begin(), extra.end());
            std::size_t const ext_len_off = 4 + 2 + 32 + 1 + 4 + 2 + 1;
            std::size_t const orig_ext_len = (static_cast<std::size_t>(out[ext_len_off]) << 8) | out[ext_len_off + 1];
            std::size_t const new_ext_len = orig_ext_len + extra.size();
            out[ext_len_off] = static_cast<std::uint8_t>(new_ext_len >> 8);
            out[ext_len_off + 1] = static_cast<std::uint8_t>(new_ext_len);
            std::size_t const hs_len = out.size() - 4;
            out[1] = static_cast<std::uint8_t>(hs_len >> 16);
            out[2] = static_cast<std::uint8_t>(hs_len >> 8);
            out[3] = static_cast<std::uint8_t>(hs_len);
            return out;
        };
        auto append_exts = [&](std::initializer_list<std::uint8_t> extra) { return append_exts_to(sh13_body, extra); };
        auto dup_sv = append_exts({0x00, 43, 0x00, 0x02, 0x03, 0x04});
        if (st::is_server_hello_tls13_handshake(dup_sv) || st::parse_server_hello_handshake(dup_sv).has_value()) return 44;

        auto dup_ks = append_exts({0x00, 51, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x02, 0xaa, 0xbb});
        if (st::is_server_hello_tls13_handshake(dup_ks) || st::parse_server_hello_handshake(dup_ks).has_value()) return 47;
        st::ServerHelloAssembler dup_asm;
        if (dup_asm.feed_record(wrap_hs(dup_ks)).first != st::ServerHelloStatus::malformed) return 48;

        auto trunc_ext = append_exts({0x00, 41, 0x00, 0x08, 0xaa, 0xbb});
        if (st::is_server_hello_tls13_handshake(trunc_ext) || st::parse_server_hello_handshake(trunc_ext).has_value()) return 45;

        // Final TLS 1.3 ServerHello containing HRR-only cookie (ext 44) or 2-byte HRR key_share (ext 51) must be rejected.
        auto sh13_cookie = append_exts({0x00, 44, 0x00, 0x04, 0x00, 0x02, 0xab, 0xcd});
        if (st::parse_server_hello_handshake(sh13_cookie).has_value()) return 52;
        auto sh13_hrr_ks = append_exts_to(std::span(sh13_no_key).subspan(st::tls_header_size), {0x00, 51, 0x00, 0x02, 0x00, 0x1d});
        if (st::parse_server_hello_handshake(sh13_hrr_ks).has_value()) return 54;

        // Valid fragmented HRR with a 20 KiB cookie (>16 KiB handshake message split across two TLS records) must be accepted.
        std::vector<std::uint8_t> big_hrr{st::tls_handshake_server_hello, 0, 0, 0, 0x03, 0x03};
        big_hrr.insert(big_hrr.end(), kHrr.begin(), kHrr.end());
        big_hrr.insert(big_hrr.end(), {0x00, 0x13, 0x01, 0x00});
        std::size_t const big_ext_len = 6 + 4 + 2 + 20000;
        big_hrr.insert(big_hrr.end(), {static_cast<std::uint8_t>(big_ext_len >> 8), static_cast<std::uint8_t>(big_ext_len),
            0x00, 43, 0x00, 0x02, 0x03, 0x04, 0x00, 44, static_cast<std::uint8_t>(20002 >> 8), static_cast<std::uint8_t>(20002),
            static_cast<std::uint8_t>(20000 >> 8), static_cast<std::uint8_t>(20000)});
        big_hrr.resize(big_hrr.size() + 20000, 0x5a);
        std::size_t const bh_len = big_hrr.size() - 4;
        big_hrr[1] = static_cast<std::uint8_t>(bh_len >> 16); big_hrr[2] = static_cast<std::uint8_t>(bh_len >> 8); big_hrr[3] = static_cast<std::uint8_t>(bh_len);
        st::ServerHelloAssembler big_asm;
        if (big_asm.feed_record(wrap_hs(std::span(big_hrr).first(16000))).first != st::ServerHelloStatus::incomplete) return 53;
        if (big_asm.feed_record(wrap_hs(std::span(big_hrr).subspan(16000))).first != st::ServerHelloStatus::hello_retry_request) return 55;
    }

    std::println("ShadowTLS v3 ClientHello HMAC/SNI, wildcard-sni SSRF validation, handshake routing and chained verified records passed");
}
