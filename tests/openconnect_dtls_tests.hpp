#pragma once
#include "openconnect_test_io.hpp"

namespace oc_test {
    inline auto exchange(DtlsCipher suite, bool combined) -> void {
        auto const& keys = *relay::plugin::key_services();
        Master secret{};
        expect(keys.host->secure_random(secret.data(), secret.size()) == 0, "master secret");
        Bytes sid{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4};
        Dtls client(keys, suite, secret, sid);
        Dtls server(keys, suite, secret, sid, true);
        auto hello = client.hello();
        expect(hello && !client.established(), "ClientHello keeps handshake pending");

        auto bad = *hello;
        bad[2] = 0xfc;
        expect(!server.handshake(bad) && server.flight().empty(), "reject DTLS 1.3 wire version");
        bad = *hello;
        bad.append_range(Bytes{20, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 9});
        expect(!server.handshake(bad) && server.flight().empty(), "bad trailing ChangeCipherSpec rolls back");
        expect(server.handshake(*hello) && server.flight().size() == 3, "server sends hello and Finished");
        auto const reply = server.flight();
        bad = *hello;
        bad.resize(13 + 12 + 35);
        put16(bad.data() + 11, 12 + 35);
        expect(!server.handshake(bad), "truncated session ID on repeated ClientHello");
        expect(server.handshake(*hello) && server.flight() == reply, "retransmit original server flight");
        bad = reply[0];
        bad[13 + 12 + 35 + sid.size() + 1] ^= 1;
        expect(!client.handshake(bad) && !client.established(), "cipher suite mismatch");
        bad = reply[0];
        bad[13 + 12 + 2] ^= 0x55;
        expect(client.handshake(bad) && !client.established() && client.flight().empty(),
               "plaintext ServerHello does not complete authentication");
        bad = concat(reply);
        bad.back() ^= 1;
        expect(!client.handshake(bad) && !client.established(), "bad coalesced Finished rolls back");
        if (combined) {
            expect(client.handshake(concat(reply)).has_value(), "coalesced ServerHello, CCS and Finished");
        } else if (suite == DtlsCipher::aes_128_gcm) {
            Bytes repeated;
            for (int i = 0; i < 6; ++i) repeated.append_range(reply[0]);
            expect(client.handshake(repeated).has_value(), "multiple ServerHello records");
            Dtls other(keys, suite, secret, sid, true);
            expect(other.handshake(*hello).has_value(), "second responder");
            bad = concat(other.flight());
            bad.back() ^= 1;
            expect(!client.handshake(bad), "unverified replacement is rejected");
            expect(client.handshake(reply.back()).has_value(), "earlier traffic keys remain usable");
        } else {
            for (auto const& record : reply) expect(client.handshake(record).has_value(), "split server handshake");
        }
        expect(client.established() && client.flight().size() == 2, "client retains final flight");
        auto const final = client.flight();
        expect(client.handshake(concat(reply)) && client.flight() == final, "duplicate server Finished");
        expect(!client.handshake(reply.front()), "hello alone cannot retransmit final flight");
        bad = concat(final);
        bad.back() ^= 1;
        expect(!server.handshake(bad) && !server.established(), "server rejects invalid client Finished");
        if (combined) expect(server.handshake(concat(final)).has_value(), "coalesced client final flight");
        else for (auto const& record : final) expect(server.handshake(record).has_value(), "split client handshake");
        expect(server.established(), "server authenticated");

        Bytes packet, ip{0x45, 0, 0, 0x14, 1, 2, 3, 4, 5, 6, 7, 8};
        Plaintext frames;
        expect(client.encode(packet, CstpType::data, ip).has_value(), "encode IP record");
        auto duplicate = packet;
        bad = packet;
        bad.back() ^= 1;
        expect(!server.decode(bad, frames) && frames.empty(), "tag failure leaves replay state intact");
        expect(server.decode(packet, frames) && frames.size() == 1 && frames[0].type == CstpType::data &&
               std::ranges::equal(frames[0].payload, ip), "decrypt data in caller-owned packet");
        auto replay = server.decode(duplicate, frames);
        expect(!replay && replay.error() == Error::replay && frames.empty(), "replay rejected");
        Bytes first, second, third;
        Bytes a{1, 2, 3, 4}, b{9, 8}, c{5, 6, 7};
        expect(server.encode(first, CstpType::data, a) && server.encode(second, CstpType::dpd_req, b) &&
               server.encode(third, CstpType::data, c), "encode coalesced records");
        bad = concat({first, second});
        bad.back() ^= 1;
        expect(!client.decode(bad, frames) && frames.empty() && client.flight() == final,
               "discard partial plaintext and replay updates after a corrupt second record");
        auto good = concat({first, second, third});
        expect(client.decode(good, frames) && frames.size() == 3 && client.flight().empty(),
               "authenticated data retires final flight");
        expect(frames[0].type == CstpType::data && std::ranges::equal(frames[0].payload, a) &&
               frames[1].type == CstpType::dpd_req && std::ranges::equal(frames[1].payload, b) &&
               frames[2].type == CstpType::data && std::ranges::equal(frames[2].payload, c),
               "coalesced datagram preserves all three records");
        expect(server.encode(bad, CstpType::keepalive, {}).has_value(), "encode keepalive");
        bad[1] = bad[2] = 3;
        expect(!client.decode(bad, frames), "reject TLS version in DTLS record");
        Bytes largest(16383, 0x22);
        expect(client.encode(packet, CstpType::data, largest) && server.decode(packet, frames) &&
               frames.size() == 1 && std::ranges::equal(frames.front().payload, largest), "DTLS 16 KiB limit");
        largest.push_back(1);
        expect(!client.encode(packet, CstpType::data, largest), "record includes the type byte");
    }

    inline auto negotiation() -> void {
        auto const& keys = *relay::plugin::key_services();
        std::string request;
        std::string fingerprint(64, 'a');
        write_auth_request(request, {.host = "vpn.example.com", .agent = "AnyConnect", .group = "corp-mtls",
                                     .fingerprint = fingerprint, .step = AuthStep::primary});
        expect(request.contains("X-Client-Cert-SHA256: " + fingerprint) && request.contains("<auth/>") &&
               !request.contains("<password>"), "certificate-only XML request");
        Authentication auth(keys);
        expect(parse_auth(auth, R"(<config-auth client="vpn" type="complete"><session-token>tok-mtls-123</session-token></config-auth>)")
               && auth.certificate_accepted && auth.cookie == "tok-mtls-123", "certificate auth response");
        request.clear();
        write_connect_request(request, "vpn.example.com", "AnyConnect", auth.cookie, 1400, Bytes{0, 0x11, 0x22});
        expect(request.contains("X-DTLS12-CipherSuite: ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305:"
                                "ECDHE-RSA-AES128-GCM-SHA256\r\n") &&
               request.contains("X-DTLS-Master-Secret: 001122\r\n") &&
               !request.contains("TLS_AES_") && !request.contains("ECDHE-ECDSA") && !request.contains("PSK-AES"),
               "advertise exactly the supported DTLS 1.2 suites");
        Profile profile(keys);
        auto selected = [&](std::string_view name) {
            auto response = std::string("HTTP/1.1 200 OK\r\nX-DTLS-Session-ID: 11223344\r\nX-DTLS12-CipherSuite: ");
            response.append(name).append("\r\n\r\n");
            Negotiation n;
            expect(n.parse(profile, response).has_value(), "parse suite");
            return n.suite;
        };
        expect(selected("ECDHE-RSA-AES128-GCM-SHA256") == DtlsCipher::aes_128_gcm &&
               selected("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384") == DtlsCipher::aes_256_gcm &&
               selected("ECDHE-RSA-CHACHA20-POLY1305") == DtlsCipher::chacha20_poly1305,
               "supported cipher names");
        for (auto name : {"", "AES256-CBC", "ECDHE-ECDSA-AES256-GCM-SHA384", "PSK-AES256-GCM-SHA384",
                          "TLS_AES_256_GCM_SHA384"}) expect(!selected(name), "reject unsupported DTLS suite");
        Negotiation n;
        expect(n.parse(profile, "HTTP/1.1 200 OK\r\nX-CSTP-Address: 10.77.0.5\r\nX-CSTP-Netmask: 255.255.255.0\r\n"
                                "X-DTLS-Session-ID: aabbccdd\r\nX-DTLS12-CipherSuite: ECDHE-RSA-AES256-GCM-SHA384\r\n"
                                "X-DTLS-Port: 443\r\nX-DTLS-MTU: 1380\r\nX-DTLS-DPD: 25\r\n\r\n") &&
               n.suite == DtlsCipher::aes_256_gcm && n.dtls_port == 443 && n.dtls_mtu == 1380 && n.dtls_dpd == 25 &&
               n.ipv4.prefix == 24, "negotiated address, cipher, MTU and timers");
    }
}
