#pragma once

namespace {
    auto test_datagram_ring() -> bool {
        tuic::detail::PacketQueue<3> queue;
        std::array<std::uint8_t,1> data{1};
        for (unsigned i=0;i<16;++i) {
            queue.emplace_back(data.begin(),data.end());
            queue.emplace_back(data.begin(),data.end());
            queue.pop_front();
            queue.push_front({2});
            queue.emplace_back(data.begin(),data.end());
            if (queue.size()!=3 || queue.front()[0]!=2) return false;
            queue.pop_front();
            if (queue.front()[0]!=1) return false;
            queue.pop_front();
            queue.pop_front();
        }
        std::array<std::uint8_t,2> header{5,2};
        tuic::UdpFragment fragment{header, data, 1, 0};
        queue.append_fragment(fragment);
        auto const* storage=queue.front().data();
        queue.pop_front();
        data[0]=42;
        queue.append_fragment(fragment);
        if (queue.front().data()!=storage || queue.front()!=std::vector<std::uint8_t>{5,2,42}) return false;
        queue.pop_front();
        queue.push_front({3});
        queue.clear();
        queue.push_front({4});
        return queue.size()==1 && queue.front()[0]==4;
    }
    auto test_udp_inbox() -> bool {
        tuic::detail::UdpInbox inbox;
        auto packet = [](std::uint16_t id, std::uint16_t tag, std::size_t length = 1) {
            tuic::IncomingUdpPacket p;
            p.assoc_id = id;
            p.destination.port = tag;
            p.payload.resize(length);
            return p;
        };
        if (inbox.push(packet(42, 0))) return false;
        inbox.open(42);
        for (unsigned i = 0; i < 1024; ++i) if (!inbox.push(packet(42, static_cast<std::uint16_t>(i)))) return false;
        if (inbox.push(packet(42, 0))) return false;
        inbox.open(7);
        for (unsigned i = 0; i < 512; ++i) {
            auto p = inbox.take();
            if (!p || p->destination.port != i) return false;
        }
        if (inbox.push(packet(42, 0)) || !inbox.push(packet(7, 1))) return false;
        inbox.close(42);
        if (inbox.contains(42) || inbox.peek(42) || !inbox.peek() || inbox.take()->assoc_id != 7) return false;
        for (unsigned i = 0; i < 32; ++i) if (!inbox.push(packet(7, static_cast<std::uint16_t>(i), 32768))) return false;
        if (inbox.push(packet(7, 0))) return false;
        inbox.open(65535);
        inbox.close(7);
        if (!inbox.push(packet(65535, 1, 1)) || !inbox.take(65535) || inbox.peek()) return false;
        inbox.clear();
        if (inbox.contains(65535) || inbox.take()) return false;

        // Compare indexed reads and removals against a single arrival-order FIFO.
        std::deque<std::pair<std::uint16_t, std::uint16_t>> expected;
        for (std::uint16_t i = 0; i < 256; ++i) inbox.open(i);
        std::minstd_rand random(47);
        for (std::uint16_t i = 0; i < 20000; ++i) {
            auto const id = static_cast<std::uint16_t>(random() % 256);
            if (i % 31 == 0) {
                inbox.close(id);
                std::erase_if(expected, [&](auto item) { return item.first == id; });
                inbox.open(id);
            }
            if (expected.size() < 900 && i % 5 != 0) {
                if (!inbox.push(packet(id, i))) return false;
                expected.emplace_back(id, i);
            } else {
                auto wanted = i % 3 ? std::optional{id} : std::nullopt;
                auto it = std::ranges::find_if(expected, [&](auto item) { return !wanted || item.first == id; });
                auto peek = inbox.peek(wanted);
                if (bool(peek) != (it != expected.end()) || (peek && peek->destination.port != it->second)) return false;
                auto p = inbox.take(wanted);
                if (bool(p) != (it != expected.end())) return false;
                if (p) {
                    if (p->assoc_id != it->first || p->destination.port != it->second) return false;
                    expected.erase(it);
                }
            }
        }
        for (auto [id, tag] : expected) {
            auto p = inbox.take();
            if (!p || p->assoc_id != id || p->destination.port != tag) return false;
        }
        return !inbox.peek() && !inbox.take();
    }

    auto test_late_udp_replies() -> bool {
        tuic::detail::UdpInbox inbox;
        tuic::UdpDefragmenter fragments;
        inbox.open(7);
        inbox.open(8);
        tuic::TargetAddress target{tuic::AddressType::ipv4, {}, {127, 0, 0, 1}, 53};
        std::array<std::uint8_t, 2> first{1, 2}, last{3, 4};
        auto pending = inbox.receive({{8, 42, 2, 1, 2, {}}, last}, true, fragments, 10);
        if (!pending || *pending || fragments.active_entries() != 1) return false;
        inbox.close(7);
        for (std::uint16_t id = 0; id <= tuic::max_defrag_entries; ++id) {
            auto late = inbox.receive({{7, id, 2, 0, 2, target}, first}, false, fragments, 20);
            if (!late || *late || fragments.active_entries() != 1) return false;
        }
        auto single = inbox.receive({{7, 42, 1, 0, 2, target}, first}, true, fragments, 30);
        if (!single || *single || inbox.peek()) return false;
        auto done = inbox.receive({{8, 42, 2, 0, 2, target}, first}, true, fragments, 40);
        if (!done || !*done || fragments.active_entries() || fragments.next_expiry_ns()) return false;
        auto packet = inbox.take();
        return packet && packet->assoc_id == 8 && packet->over_stream && packet->destination == target &&
               packet->payload == std::vector<std::uint8_t>{1, 2, 3, 4} && !inbox.peek();
    }

    auto test_tuic_lazy_buffers() -> int {
        using Out = tuic::detail::StreamOutput<65536>;
        using Rx = tuic::detail::StreamRx<65536>;
        static_assert(sizeof(Out) < 512, "StreamOutput must lazily heap-allocate rather than embedding 64 KiB");
        static_assert(sizeof(Rx) < 128, "StreamRx must lazily heap-allocate rather than embedding 64 KiB");

        Out out;
        if (!out.empty() || out.pending()) return 40;
        std::vector<std::uint8_t> first(900);
        for (std::size_t i = 0; i < first.size(); ++i) first[i] = static_cast<std::uint8_t>(i * 3u + 1u);
        if (!out.append(first) || !out.pending()) return 41;
        auto v0 = out.view();
        if (v0[0].size() != 900 || !v0[1].empty()) return 42;
        auto const* retained_ptr = v0[0].data();
        if (!out.accept(900)) return 46;

        // Grow across 1K -> 4K -> 16K while first 900 bytes stay un-ACKed (must retire old ring at stable address).
        std::vector<std::uint8_t> second(5000);
        for (std::size_t i = 0; i < second.size(); ++i) second[i] = static_cast<std::uint8_t>(i * 5u + 9u);
        if (!out.append(second)) return 43;
        if (retained_ptr[0] != first[0] || retained_ptr[899] != first[899]) return 44;

        // 0-RTT rejection replays both allocations without copying the payload.
        auto const* second_ptr = out.view()[0].data();
        out.rewind_for_replay();
        auto va = out.view();
        if (va[0].data() != retained_ptr || va[1].data() != second_ptr) return 45;
        std::vector<std::uint8_t> seen(va[0].begin(), va[0].end());
        seen.insert(seen.end(), va[1].begin(), va[1].end());
        std::vector<std::uint8_t> expected(first.begin(), first.end());
        expected.insert(expected.end(), second.begin(), second.end());
        if (seen != expected) return 48;
        if (!out.accept(expected.size())) return 47;
        if (!out.acknowledge(0, 900) || !out.acknowledge(900, second.size()) || !out.empty()) return 49;

        // StreamRx wraparound + lazy growth + span linearization.
        Rx rx;
        if (!rx.empty() || rx.size() != 0) return 50;
        if (!rx.append(first) || rx.size() != 900) return 51;
        std::array<std::uint8_t, 500> pulled{};
        if (rx.pull(pulled) != 500 || rx.size() != 400) return 52;
        if (!rx.append(second) || rx.size() != 5400) return 53;
        auto sp = rx.span();
        if (sp.size() != 5400 || sp[0] != first[500] || sp[400] != second[0] || sp[5399] != second[4999]) return 54;
        rx.consume(400);
        if (rx.size() != 5000 || rx[0] != second[0]) return 55;
        rx.release_if_drained();
        if (!rx.allocated() || rx.size() != 5000) return 60;
        rx.consume(5000);
        rx.release_if_drained();
        if (rx.allocated() || !rx.append(first)) return 61;
        rx.clear();
        if (!rx.empty() || rx.size() != 0) return 56;
        tuic::detail::StreamRx<11> odd;
        odd.consume(1);
        if (!odd.append(std::span(first).first(9))) return 57;
        odd.consume(7);
        if (!odd.append(std::span(second).first(9)) || odd.size() != 11 ||
            odd[0] != first[7] || odd[4] != second[2] || odd[10] != second[8]) return 58;
        odd.consume(6);
        if (!std::ranges::equal(odd.span(), std::span(second).subspan(4, 5))) return 59;
        return 0;
    }
}
