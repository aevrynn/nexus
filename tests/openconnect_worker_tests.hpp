#pragma once
#include "openconnect_dtls_tests.hpp"

namespace oc_test {
    inline auto begin(Fixture& f, Worker& worker) -> Master {
        std::uint64_t next{};
        expect(worker.poll(f.clock_ms, next) == 0 && f.dial.kind == NX_IP_TLS, "connect over TLS");
        f.connected();
        auto request = std::string_view(reinterpret_cast<char const*>(f.write_tls.output.data()), f.write_tls.output.size());
        constexpr std::string_view field = "X-DTLS-Master-Secret: ";
        auto start = request.find(field);
        Master master{};
        expect(start != request.npos && decode_hex_exact(request.substr(start + field.size(), 96), master),
               "capture the negotiated DTLS master from the test TLS channel");
        f.write_tls.written();
        f.read_tls.deliver(bytes("HTTP/1.1 200 OK\r\nX-CSTP-Address: 10.99.0.2\r\nX-CSTP-DPD: disabled\r\n"));
        f.read_tls.deliver(bytes("X-DTLS-Session-ID: aabbccdd\r\nX-DTLS-Port: 444\r\nX-DTLS-DPD: 10\r\n"
                                 "X-CSTP-Keepalive: disabled\r\n\r\n"));
        expect(f.dial.kind == NX_IP_DATAGRAM, "dial the negotiated DTLS peer");
        f.connected();
        expect(f.packets.size() == 1 && f.read_udp.done, "ClientHello queued and receiver active");
        return master;
    }

    inline auto fallback() -> void {
        std::uint64_t next{};
        for (bool strict : {true, false}) {
            Fixture f;
            f.profile.fallback = !strict;
            Worker worker(f.profile, f.host, 1);
            (void)begin(f, worker);
            expect(f.revision == (strict ? 0u : 1u), "strict mode delays publication");
            expect(worker.poll(1000, next) == 0 && next == 1250, "first DTLS retry");
            expect(worker.poll(1250, next) == 0 && f.packets.size() == 2 && f.packets[0] == f.packets[1],
                   "retry the original hello");
            for (int i = 0; i < 20; ++i) f.read_udp.deliver(Bytes{22, 0xfe, 0xfd, 0});
            expect(!f.closed_udp && !f.failed, "malformed handshakes do not count as transport errors");
            expect(worker.poll(5999, next) == 0 && !f.closed_udp && next == 6000, "retry respects deadline");
            auto const status = worker.poll(6000, next);
            expect((status < 0) == strict && f.failed == strict && f.closed_udp, "handshake deadline policy");
            if (!strict) {
                Bytes packet{0x45, 0, 0, 4};
                nx_ip_packet ip{packet.data(), packet.size(), 4};
                expect(worker.send(1, std::span(&ip, 1), 6000) == 1 &&
                       std::ranges::equal(f.write_tls.output, frame(CstpType::data, packet)), "fallback sends via CSTP");
            }
            worker.stop();
            f.drain();
            expect(f.closed_tls && !f.mtu, "stop withdraws the IP lease");
        }

        for (bool errors : {true, false}) {
            Fixture f;
            Worker worker(f.profile, f.host, 1);
            auto master = begin(f, worker);
            Dtls peer(f.keys, DtlsCipher::aes_256_gcm, master, {0xaa, 0xbb, 0xcc, 0xdd}, true);
            expect(peer.handshake(f.packets.front()).has_value(), "accept ClientHello");
            f.read_udp.deliver(concat(peer.flight()));
            expect(f.packets.size() == 3 && peer.handshake(f.packets[1]) && peer.handshake(f.packets[2]) &&
                   peer.established(), "authenticated handshake through the common port");
            for (int i = 0; i < 20; ++i) f.read_udp.deliver(Bytes{23, 0xfe, 0xfd, 0});
            expect(!f.closed_udp && !f.failed, "malformed data cannot take the DTLS channel down");
            if (errors) {
                for (int i = 0; i < 4; ++i) f.read_udp.complete(NX_TASK_FAILED);
                expect(!f.closed_udp, "four consecutive transport errors tolerated");
                f.read_udp.complete(NX_TASK_FAILED);
            } else {
                Plaintext records;
                for (std::uint64_t time : {11000u, 21000u, 31000u}) {
                    auto const before = f.packets.size();
                    expect(worker.poll(time, next) == 0 && f.packets.size() == before + 1 && !f.closed_udp,
                           "DPD sent after missed interval");
                    expect(peer.decode(f.packets.back(), records) && records.size() == 1 &&
                           records[0].type == CstpType::dpd_req, "DPD probe authenticates");
                }
                expect(worker.poll(41000, next) == 0, "DPD timeout retains CSTP");
            }
            expect(f.closed_udp && !f.closed_tls && !f.failed && f.revision == 1,
                   "transport errors and missed probes retire only the UDP channel");
            worker.stop();
            f.drain();
        }
    }

    inline auto strict_and_cancel() -> void {
        Fixture f;
        f.profile.fallback = false;
        Worker worker(f.profile, f.host, 1);
        auto master = begin(f, worker);
        Dtls peer(f.keys, DtlsCipher::aes_256_gcm, master, {0xaa, 0xbb, 0xcc, 0xdd}, true);
        expect(peer.handshake(f.packets.front()).has_value(), "server accepts hello");
        f.deferred_udp = true;
        f.read_udp.deliver(concat(peer.flight()));
        std::uint64_t next{};
        expect(f.write_udp.done && worker.poll(1000, next) == 0 && !f.revision && !f.read_udp.done,
               "deferred CCS keeps early UDP records in the socket");
        expect(peer.handshake(f.write_udp.output).has_value(), "peer accepts CCS");
        f.write_udp.written();
        expect(worker.poll(1000, next) == 0 && !f.revision && !f.read_udp.done, "final Finished still pinned");
        expect(peer.handshake(f.write_udp.output) && peer.established(), "peer accepts Finished");
        f.write_udp.written();
        expect(worker.poll(1000, next) == 0 && f.revision == 1 && f.mtu == 1400 && f.read_udp.done,
               "publish only after both writes complete");
        Bytes first{0x45, 1}, second{0x45, 2}, a, b;
        expect(peer.encode(a, CstpType::data, first) && peer.encode(b, CstpType::data, second),
               "coalesced IP datagram");
        f.capacity = 1;
        f.read_udp.deliver(concat({a, b}));
        expect(f.delivered == Flight{first} && !f.read_udp.done, "UDP backpressure pins unconsumed suffix");
        f.capacity = 0;
        expect(worker.poll(1000, next) == 0 && f.delivered == Flight{first} && next == 1005,
               "blocked UDP suffix does not replay the prefix");
        f.capacity = 1;
        expect(worker.poll(1005, next) == 0 && f.delivered == Flight{first, second} && f.read_udp.done,
               "UDP resumes from the first unconsumed packet");
        Bytes packet{0x45, 0, 0, 20};
        nx_ip_packet ip{packet.data(), packet.size(), 4};
        expect(!worker.send(2, std::span(&ip, 1), 1000) && !f.write_udp.done, "reject stale lease");
        expect(worker.send(1, std::span(&ip, 1), 1000) == 1 && f.write_udp.done, "queue data write");
        auto pinned = Bytes(f.write_udp.output.begin(), f.write_udp.output.end());
        worker.stop();
        expect(f.closed_tls && f.closed_udp && f.revision == 2 && !f.mtu &&
               std::ranges::equal(f.write_udp.output, pinned), "storage survives channel retirement");
        f.drain();

        Fixture late;
        Worker pending(late.profile, late.host, 1);
        expect(pending.poll(1000, next) == 0 && late.dial.done, "pending dial");
        pending.stop();
        expect(late.cancelled == late.dial.id, "cancel pending dial");
        late.connected();
        expect(late.closed_tls && !late.write_tls.done && !late.revision, "late dial cannot publish a lease");
    }

    inline auto stream_backpressure() -> void {
        Fixture f;
        f.profile.dtls = false;
        Worker worker(f.profile, f.host, 1);
        std::uint64_t next{};
        expect(worker.poll(1000, next) == 0 && f.dial.kind == NX_IP_TLS, "CSTP dial");
        f.connected();
        f.write_tls.written();
        auto header = bytes("HTTP/1.1 200 OK\r\nX-CSTP-Address: 10.91.0.2\r\nX-CSTP-MTU: 1360\r\n\r\n");
        Bytes reply(header.begin(), header.end());
        auto const probe = bytes("check");
        reply.append_range(frame(CstpType::dpd_req, probe));
        Bytes first{0x45, 1}, second{0x45, 2};
        reply.append_range(frame(CstpType::data, first));
        reply.append_range(frame(CstpType::data, second));
        f.capacity = 1;
        f.read_tls.deliver(reply);
        expect(f.mtu == 1360 && f.address.address.bytes[1] == 91 && f.delivered == Flight{first},
               "CONNECT read-ahead survives publication and backpressure");
        expect(!f.read_tls.done && std::ranges::equal(f.write_tls.output, frame(CstpType::dpd_resp, probe)),
               "coalesced DPD response precedes queued data");
        f.write_tls.written();
        expect(worker.poll(1000, next) == 0 && f.delivered == Flight{first, second} && f.read_tls.done,
               "CSTP resumes the unconsumed packet");
        nx_ip_packet ip{first.data(), first.size(), 4};
        expect(worker.send(1, std::span(&ip, 1), 1000) == 1 && f.write_tls.done, "queue CSTP data");
        f.write_tls.complete(NX_TASK_FAILED, 3);
        expect(f.failed && !f.write_tls.done && !f.dial.done, "failed prefix is never retransmitted");
        worker.stop();
        f.drain();
    }

    inline auto retry_final_flight() -> void {
        Fixture f;
        f.profile.fallback = false;
        Worker worker(f.profile, f.host, 1);
        auto master = begin(f, worker);
        Dtls peer(f.keys, DtlsCipher::aes_256_gcm, master, {0xaa, 0xbb, 0xcc, 0xdd}, true);
        expect(peer.handshake(f.packets.front()).has_value(), "responder handshake");
        f.deferred_udp = true;
        f.read_udp.deliver(concat(peer.flight()));
        f.write_udp.written();
        Bytes original(f.write_udp.output.begin(), f.write_udp.output.end());
        f.write_udp.complete(NX_TASK_FAILED);
        std::uint64_t next{};
        expect(worker.poll(1000, next) == 0 && next == 1250 && !f.revision && !f.read_udp.done,
               "failed final packet preserves the retry deadline");
        f.clock_ms = 1250;
        expect(worker.poll(1250, next) == 0 && f.write_udp.done, "retry includes CCS");
        expect(peer.handshake(f.write_udp.output).has_value(), "retried CCS");
        f.write_udp.written();
        expect(std::ranges::equal(f.write_udp.output, original) && peer.handshake(f.write_udp.output) &&
               peer.established(), "retry reuses identical Finished ciphertext");
        f.write_udp.written();
        expect(worker.poll(1250, next) == 0 && f.revision && f.read_udp.done && !f.failed,
               "successful retry resumes receiving and publishes lease");
        worker.stop();
        f.drain();
    }

    inline auto run_transport() -> void {
        negotiation();
        for (auto suite : {DtlsCipher::aes_256_gcm, DtlsCipher::aes_128_gcm, DtlsCipher::chacha20_poly1305})
            for (bool combined : {false, true}) exchange(suite, combined);
        ReplayWindow window;
        expect(window.accept(65534) && window.accept(65535) && window.accept(65536) &&
               window.accept(65533) && !window.accept(65535) && !window.accept(65472),
               "48-bit sequence crosses 16-bit boundary with reordering and replay rejection");
        fallback();
        strict_and_cancel();
        retry_final_flight();
        stream_backpressure();
    }
}
