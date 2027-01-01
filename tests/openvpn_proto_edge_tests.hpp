#pragma once

namespace ovpn_r2_proto_tests {
    inline auto check(bool ok, std::string_view msg) -> void {
        if (!ok) {
            std::cerr << "FAIL [r2-proto]: " << msg << '\n';
            std::exit(1);
        }
    }

    inline auto test_openvpn_control_r2() -> void {
        using namespace ovpn;
        // R2 M-1: ControlChannel must not mutate epoch on SOFT_RESET_V1 when allow_new_soft_reset == false,
        // and must reject a second peer soft-reset with a different key_id while one is already active.
        ControlChannel srv(0x1111, true), cli(0x2222, false);
        check(srv.on_packet(cli.begin_client_reset(100), false).has_value(), "R2 M-1 init reset");
        check(cli.on_packet(srv.make_server_reset(100), false).has_value(), "R2 M-1 srv reset");

        ControlPacket wrong_phase_sr{
            .opcode = Opcode::control_soft_reset_v1, .key_id = 1,
            .session_id = 0x2222, .remote_session_id = 0x1111, .packet_id = 0};
        check(!srv.on_packet(wrong_phase_sr, false).has_value(), "R2 M-1 wrong-phase soft-reset rejected");
        check(srv.key_id() == 0 && !srv.soft_reset_in_progress() && !srv.consume_peer_soft_reset().has_value(),
              "R2 M-1 epoch untouched when allow_new_soft_reset=false");

        // Now allow soft-reset -> transitions to key_id 1; a second soft-reset for key_id 2 must be rejected.
        check(srv.on_packet(wrong_phase_sr, true).has_value(), "R2 M-1 valid soft-reset accepted");
        check(srv.key_id() == 1 && srv.soft_reset_in_progress() && srv.consume_peer_soft_reset() == 1,
              "R2 M-1 valid soft-reset sets key_id=1");
        ControlPacket second_sr{
            .opcode = Opcode::control_soft_reset_v1, .key_id = 2,
            .session_id = 0x2222, .remote_session_id = 0x1111, .packet_id = 0};
        check(!srv.on_packet(second_sr, true).has_value(), "R2 M-1 concurrent second soft-reset rejected");
        check(srv.key_id() == 1 && srv.soft_reset_in_progress(), "R2 M-1 epoch stays key_id=1");

        // R2 M-2: available_tx_bytes() tracks send-window backpressure and frees as ACKs arrive.
        ControlChannel tx(0x3333, false), rx(0x4444, true);
        check(rx.on_packet(tx.begin_client_reset(100), false).has_value(), "R2 M-2 reset");
        auto srst = rx.make_server_reset(100);
        check(tx.on_packet(srst, false).has_value(), "R2 M-2 ack reset");
        auto init_avail = tx.available_tx_bytes();
        check(init_avail >= 64000u, "R2 M-2 full send window available");
        std::vector<std::uint8_t> big(init_avail, 0xAB);
        std::vector<std::uint32_t> ids;
        auto remember = [&](ControlPacket const& packet) {
            if (!packet.packet_id) return false;
            ids.push_back(*packet.packet_id);
            return true;
        };
        check(tx.enqueue_tls_bytes(big, 110, remember) && ids.size() == 64 && tx.available_tx_bytes() == 0,
              "R2 M-2 full window saturates available_tx_bytes");
        check(!tx.enqueue_tls_bytes(std::span(big).first(1), 111, remember) && ids.size() == 64,
              "full window refuses enqueue without emitting a partial record");
        // ACK first 4 packets -> frees 4000 bytes!
        ControlPacket ack_pkt{
            .opcode = Opcode::ack_v1, .key_id = 0, .session_id = 0x4444,
            .acks = {ids[0], ids[1], ids[2], ids[3]},
            .remote_session_id = 0x3333};
        check(tx.on_packet(ack_pkt, false).has_value() && tx.available_tx_bytes() == 4000u,
              "R2 M-2 ACKs reopen reliable send window");
        ids.clear();
        check(tx.enqueue_tls_bytes(Bytes(2500, 0xCD), 125, remember) && ids.size() == 3 && tx.available_tx_bytes() == 1000,
              "R2 M-2 resumed flight emits remaining chunks");
        ids.clear();
        check(tx.retransmit_due(459, remember) && ids.empty(), "no retransmission before deadline");
        check(tx.retransmit_due(460, remember) && ids.size() == 60 && ids.front() == 5 && ids.back() == 64,
              "retransmit only due unacknowledged frames");
        ids.clear();
        check(tx.retransmit_due(475, remember) && ids == std::vector<std::uint32_t>{65, 66, 67},
              "second flight retains its own deadline");
    }

    inline auto test_control_retransmission() -> void {
        using namespace ovpn;
        ControlChannel tx(0x1111), rx(0x2222, true);
        check(rx.on_packet(tx.begin_client_reset(10)) && tx.retransmit_at() == 360,
              "reset starts its own retransmission timer");
        check(tx.on_packet(rx.make_server_reset(20)) && !tx.retransmit_at(),
              "reset acknowledgment disarms the window");

        std::vector<std::uint32_t> sent;
        auto emit = [&](ControlPacket const& p) {
            if (!p.packet_id) return false;
            sent.push_back(*p.packet_id);
            return true;
        };
        auto due = [&](std::uint64_t now, std::vector<std::uint32_t> const& expected) {
            sent.clear();
            check(tx.retransmit_due(now, emit) && sent == expected, "only retransmit the due packet IDs");
        };
        auto ack = [&](std::vector<std::uint32_t> ids, std::uint8_t key = 0,
                       std::uint64_t sender = 0x2222, std::uint64_t recipient = 0x1111) {
            check(tx.on_packet({.opcode = Opcode::ack_v1, .key_id = key, .session_id = sender,
                                .acks = std::move(ids), .remote_session_id = recipient}).has_value(),
                  "process control acknowledgments");
        };
        check(tx.enqueue_tls_bytes(Bytes(8000, 0xab), 100, emit) && sent.size() == 8,
              "send eight control packets");
        ack({2, 2, 2, 99});
        ack({2, 99});
        ack({1, 3, 4, 5}, 1);
        ack({1, 3, 4, 5}, 0, 0x3333);
        ack({1, 3, 4, 5}, 0, 0x2222, 0x3333);
        ack({4});
        check(tx.available_tx_bytes() == 58'000 && tx.retransmit_at() == 450,
              "only two distinct higher in-flight IDs match this session and key");
        due(200, {});
        ack({4, 3});
        due(201, {1});
        ack({2, 3, 4, 5, 6});
        due(202, {});
        ack({7});
        due(203, {1});
        check(tx.retransmit_at() == 450, "a later frame keeps its initial deadline");
        due(449, {});
        due(450, {8});
        check(tx.retransmit_at() == 1150, "first timed retry uses its own doubled interval");
        ack({8});
        check(tx.retransmit_at() == 1603, "two fast retries doubled only the missing frame's interval");
        due(1602, {});

        // A late worker wakeup schedules the next interval from actual send time.
        std::uint64_t now = 1630;
        for (auto delay : {2800u, 5600u, 11200u, 22400u, 44800u, 60000u, 60000u}) {
            due(now, {1});
            now += delay;
            check(tx.retransmit_at() == now, "per-frame backoff caps at sixty seconds");
            due(now - 1, {});
        }
        ack({1});
        check(!tx.retransmit_at() && !tx.has_unacked(), "retiring the last slot disarms the timer");
        due(now, {});

        check(tx.enqueue_tls_bytes(Bytes(4000, 0xcd), now, emit), "queue another flight before rekey");
        ack({10, 11, 12});
        check(tx.retransmit_at() == 0, "gap ready for fast retransmission");
        check(tx.begin_next_soft_reset(now) && tx.key_id() == 1 && tx.retransmit_at() == now + 350,
              "new epoch clears the previous gap and initializes reset backoff");
        ack({0, 9});
        due(now, {});
        due(now + 350, {0});
        tx.abort_soft_reset(now + 351);
        check(!tx.retransmit_at() && !tx.begin_next_soft_reset(now + 1350),
              "rollback drops the failed flight and respects renegotiation backoff");
        check(tx.begin_next_soft_reset(now + 1351) && tx.key_id() == 2,
              "retry starts a fresh epoch at the end of the backoff");
        ack({0}, 1);
        check(tx.retransmit_at() == now + 1701, "stale ACK cannot retire the new reset with the same ID");
        ack({0}, 2);
        check(!tx.retransmit_at(), "matching reset ACK disarms the timer");
    }

    inline auto test_tcp_record_splits() -> void {
        using namespace ovpn;
        Bytes const stream{0, 3, 10, 11, 12, 0, 1, 13, 0, 2, 14, 15};
        std::vector<Bytes> const expected{{10, 11, 12}, {13}, {14, 15}};
        for (std::size_t step = 1; step <= stream.size(); ++step) {
            TcpFrames frames;
            std::vector<Bytes> decoded;
            Packet rest(stream);
            while (!rest.empty()) {
                auto chunk = rest.first(std::min(step, rest.size()));
                check(frames.feed(chunk, [&](Packet frame) {
                    decoded.emplace_back(frame.begin(), frame.end());
                    return true;
                }), "fragmented TCP frame");
                rest = rest.subspan(chunk.size());
            }
            check(decoded == expected && frames.partial.empty(), "TCP length and payload split boundaries");
        }
        TcpFrames frames;
        auto reject = [](Packet) { return false; };
        check(frames.feed(Packet(stream).first(1), reject) &&
              !frames.feed(Packet(stream).first(1), reject), "reject split zero-length TCP frame");
        std::size_t calls = 0;
        TcpFrames closed;
        check(!closed.feed(stream, [&](Packet) { ++calls; return false; }) && calls == 1,
              "a closed tunnel stops parsing the rest of the stream");
    }

    inline auto run_all() -> void {
        test_openvpn_control_r2();
        test_control_retransmission();
        test_tcp_record_splits();
    }
}
