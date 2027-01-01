#pragma once

namespace {
    auto test_tuic_auth_deadline_on_receive(TempDir const& tmp) -> int {
        namespace t = tuic_plugin;
        using tuic_test::Port;
        auto outbound = tuic_test::profile(false,tmp.uuid,tmp.pass,"udp-over-stream #true");
        auto inbound = tuic_test::profile(true,tmp.uuid,tmp.pass);
        Port client(*outbound), server(*inbound);
        if (client.reserved != t::auth_size || client.signal() || server.signal() || client.writes.size() != 1) return 70;
        auto const auth = client.writes.front();
        auto deadline = server.app.expiry(server.connection);
        if (deadline != server.now + 5'000'000'000ULL) return 71;
        Port late(*inbound);
        if (late.signal()) return 72;
        late.now = deadline;
        if (late.command(auth) != NX_QUIC_ERROR || late.published) return 73;
        Port denied(*inbound);
        denied.deny = true;
        if (denied.signal() || denied.command(auth) != NX_QUIC_ERROR || denied.published) return 74;

        nx_quic_flow flow{};
        auto dst = tuic_test::target(4,std::array<std::uint8_t,4>{127,0,0,1},53);
        if (client.open({.network=NX_UDP},flow)) return 75;
        std::vector<std::uint8_t> early(1501,0x5a);
        if (client.send(flow,dst,early) || client.packets.size() != 2) return 76;
        for (auto const& packet : client.packets)
            if (server.command(packet)) return 77;
        if (!server.received.empty()) return 78;
        for (std::int64_t id = 0; id < 16; id += 4) {
            nx_quic_stream stream{id,nullptr};
            if (server.event(stream,NX_QUIC_STREAM_RESET)) return 79;
        }
        nx_quic_stream control{2,nullptr};
        server.now += 20'000'000;
        auto command = t::Bytes(auth);
        if (server.data(control,command.first(17),NX_QUIC_UNIDIRECTIONAL) || server.published ||
            server.data(control,command.subspan(17),NX_QUIC_UNIDIRECTIONAL | NX_QUIC_END,17) ||
            server.event(control,NX_QUIC_STREAM_DESTROY)) return 80;
        if (server.published != 1 || server.app.expiry(server.connection) || server.resets != 4 ||
            server.expanded.bidi_streams != t::increase.bidi_streams ||
            server.received.size() != 1 || server.received.front() != early) return 81;
        if (client.event(control,NX_QUIC_STREAM_SENT) || client.reserved ||
            client.event(control,NX_QUIC_STREAM_ACK,0,t::auth_size)) return 82;
        for (auto size : {0u,1501u,8192u,32768u,65535u}) {
            std::vector<std::uint8_t> payload(size,0xc7);
            client.packets.clear();
            if (client.send(flow,dst,payload) || client.packets.size() != std::max(1u,(size + 8174) / 8175)) return 83;
            for (auto const& packet : client.packets)
                if (server.command(packet)) return 84;
            if (server.received.back() != payload) return 85;
        }
        auto longest = tuic_test::domain(std::string(255,'a'),65535);
        std::vector<std::uint8_t> large(65535,0x51);
        client.packets.clear();
        if (t::transmit(client.port,longest,1,1,large,true,66000,false) || client.packets.size() != 1) return 86;
        auto packet = t::Bytes(client.packets.front());
        if (packet.size() != 10 + 259 + 65535 || server.data(control,packet.first(8192),NX_QUIC_UNIDIRECTIONAL) ||
            server.data(control,packet.subspan(8192),NX_QUIC_UNIDIRECTIONAL | NX_QUIC_END,8192) ||
            server.event(control,NX_QUIC_STREAM_DESTROY) || server.received.back() != large) return 87;
        // The expiry callback follows the first incomplete packet. Completing
        // one leaves the next packet's deadline intact.
        client.packets.clear();
        for (int i = 0; i < 2; ++i) {
            if (t::transmit(client.port,dst,flow.id,10+i,early,false,1200,false) ||
                client.datagram(client.packets[2*i])) return 88;
            client.now += 1'000'000;
        }
        if (client.app.expiry(client.connection) != tuic_test::handshake + 5'000'000'000ULL ||
            client.datagram(client.packets[1]) || client.app.expiry(client.connection) != tuic_test::handshake + 5'001'000'000ULL)
            return 89;
        client.now += 5'000'000'000ULL;
        if (client.signal(NX_QUIC_TIMEOUT) || client.app.expiry(client.connection)) return 90;
        return 0;
    }
}
