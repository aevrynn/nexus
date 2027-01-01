#pragma once

namespace {
    auto test_datagram_ring() -> bool {
        qa::DatagramQueue queue;
        for (unsigned round = 0; round < 16; ++round) {
            for (std::uint8_t i = 1; i <= 32; ++i) queue.emplace_back().push_back(i);
            queue.push_front({0});
            if (queue.size() != 33) return false;
            for (std::uint8_t i = 0; i <= 32; ++i) {
                if (queue.front().size() != 1 || queue.front()[0] != i) return false;
                queue.pop_front();
            }
        }
        if (!queue.empty()) return false;
        for (unsigned i = 0; i < 64; ++i) queue.emplace_back().assign({5,2,1});
        auto* saved = queue.front().data();
        for (unsigned i = 0; i < 64; ++i) queue.pop_front();
        queue.emplace_back().assign({5,2,42});
        if (queue.front().data() != saved || queue.front().back() != 42) return false;
        queue.pop_front();
        queue.push_front({4});
        return queue.size() == 1 && queue.front()[0] == 4;
    }

    struct InboxProbe {
        qa::Binding& binding;
        nx_quic_application_v1 const* original;
        nx_quic_application_v1 table;
        nx_quic_port_v1 const* port{};
        static inline InboxProbe* active{};
        explicit InboxProbe(qa::ClientProfile const& profile)
            : binding(const_cast<qa::Binding&>(profile.binding())), original(binding.application), table(*original) {
            active = this;
            table.create = [](void const* config,std::uint32_t role,nx_quic_port_v1 const* p,std::uint64_t now) -> void* {
                active->port = p;
                return active->original->create(config,role,p,now);
            };
            binding.application = &table;
        }
        ~InboxProbe() { binding.application = original; active = nullptr; }
        auto test(qa::Client& client) -> bool {
            auto push = [&](nx_quic_flow flow, std::uint16_t tag, qa::Bytes bytes) {
                auto peer = qt::loopback(tag);
                return port->forward->deliver(port->context,flow,{&peer},tuic_plugin::view(bytes));
            };
            std::array<std::uint8_t,1> byte{42};
            auto first = qt::udp(client);
            if (!port || !first || push({first->id,first->generation + 1},1,byte) != NX_QUIC_DENIED) return false;
            for (unsigned i = 0; i < 1024; ++i)
                if (push(*first,i + 1,byte)) return false;
            if (push(*first,1,byte) != NX_QUIC_BLOCKED) return false;
            for (unsigned i = 0; i < 1024; ++i) {
                auto* front = client.packet(*first);
                if (!front || front->peer.port != i + 1 || !std::ranges::equal(front->bytes,byte)) return false;
                client.consume(*first);
            }
            auto second = qt::udp(client);
            if (!second) return false;
            for (unsigned i = 0; i < 512; ++i)
                if (push(*first,i + 1,byte)) return false;
            if (push(*first,1,byte) != NX_QUIC_BLOCKED || push(*second,2,byte)) return false;
            client.close_udp(*first);
            if (client.packet(*first) || !client.packet(*second) || client.packet(*second)->peer.port != 2) return false;
            client.consume(*second);
            std::vector<std::uint8_t> payload(65535,17);
            for (unsigned i = 0; i < 16; ++i)
                if (push(*second,3,payload)) return false;
            if (push(*second,4,payload) != NX_QUIC_BLOCKED) return false;
            client.close_udp(*second);
            if (push(*second,5,byte) != NX_QUIC_DENIED) return false;
            std::array<nx_quic_flow,16> flows;
            std::array<std::deque<std::uint16_t>,16> model;
            for (auto& flow : flows) {
                auto opened = qt::udp(client);
                if (!opened) return false;
                flow = *opened;
            }
            std::mt19937 rng(119);
            for (std::uint16_t tag = 1; tag <= 8192; ++tag) {
                auto i = rng() % flows.size();
                auto& q = model[i];
                if (q.empty() || rng() % 2) {
                    if (push(flows[i],tag,byte)) return false;
                    q.push_back(tag);
                } else {
                    auto* packet = client.packet(flows[i]);
                    if (!packet || packet->peer.port != q.front()) return false;
                    q.pop_front();
                    client.consume(flows[i]);
                }
            }
            for (std::size_t i = 0; i < flows.size(); ++i) {
                for (auto tag : model[i]) {
                    auto* packet = client.packet(flows[i]);
                    if (!packet || packet->peer.port != tag) return false;
                    client.consume(flows[i]);
                }
                if (client.packet(flows[i])) return false;
                client.close_udp(flows[i]);
            }
            return true;
        }
    };

    auto test_late_udp_replies(std::string_view uuid,std::string_view pass) -> bool {
        auto profile = tuic_test::profile(false,uuid,pass);
        tuic_test::Port client(*profile);
        nx_quic_flow old{}, active{};
        if (client.signal() || client.open({.network=NX_UDP},old) || client.open({.network=NX_UDP},active)) return false;
        client.tunnel.close_udp(client.connection,old);
        auto target = qt::loopback(53);
        std::array<std::uint8_t,4> bytes{1,2,3,4};
        if (!client.send(old,target,bytes)) return false;
        if (tuic_plugin::transmit(client.port,target,active.id,42,bytes,false,19,false) ||
            client.packets.size() != 2 || client.datagram(client.packets[1])) return false;
        auto first = client.packets.front();
        for (std::uint16_t i = 0; i < 100; ++i) {
            client.packets.clear();
            if (tuic_plugin::transmit(client.port,target,old.id,i,bytes,false,19,false) ||
                client.datagram(client.packets[0])) return false;
        }
        if (client.datagram(first) || client.received.size() != 1 ||
            !std::ranges::equal(client.received.front(),bytes) || client.app.expiry(client.connection)) return false;
        // The final ID retires the physical connection only for new flows.
        nx_quic_flow last{};
        for (std::uint32_t id = 3; id <= 65535; ++id) {
            std::int64_t stream = -1;
            std::uint32_t flags{};
            nx_destination target{.network=NX_UDP};
            if (client.tunnel.open_outbound(client.connection,&target,&stream,&last,&flags,client.now) ||
                last.id != id || bool(flags & NX_QUIC_RETIRE) != (id == 65535)) return false;
        }
        nx_quic_flow extra{};
        if (client.open({.network=NX_UDP},extra) != NX_QUIC_RETRY ||
            client.send(last,target,bytes) || client.send(active,target,bytes)) return false;
        client.tunnel.close_udp(client.connection,last);
        return client.open({.network=NX_UDP},extra) == NX_QUIC_RETRY && client.send(last,target,bytes) == NX_QUIC_ERROR;
    }

    auto test_tuic_lazy_buffers() -> int {
        using Out = quic::StreamOutput<65536,4096,16384,65536>;
        using Rx = qa::ReceiveBuffer;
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

        // Grow across 4K -> 16K while first 900 bytes stay un-ACKed (must retire old ring at stable address).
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

        quic::NativeMemory<> memory(65536);
        Rx rx(memory.http3(),65536);
        if (rx.size() || memory.used()) return 50;
        if (!rx.append(first) || rx.size() != 900 || !memory.used()) return 51;
        std::array<std::uint8_t,500> pulled{};
        if (rx.pull(pulled) != 500 || rx.size() != 400) return 52;
        if (!rx.append(second) || rx.size() != 5400) return 53;
        std::array<std::uint8_t,5400> tail{};
        if (rx.pull(tail) != tail.size() || !std::ranges::equal(tail,std::span(expected).subspan(500))) return 54;
        if (memory.used() || !rx.append(first)) return 55;
        rx.clear();
        if (memory.used() || rx.size()) return 56;
        Rx odd(memory.http3(),11);
        if (!odd.append(std::span(first).first(9)) || odd.pull(std::span(pulled).first(7)) != 7) return 57;
        if (!odd.append(std::span(second).first(9)) || odd.size() != 11 || odd.append(first)) return 58;
        if (odd.pull(pulled) != 11 || pulled[0] != first[7] || pulled[4] != second[2] || pulled[10] != second[8]) return 59;
        return 0;
    }
}
