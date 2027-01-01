#pragma once

namespace {
    template<std::size_t Width> requires (Width == 4 || Width == 16)
    auto udp_packet(std::array<std::uint8_t, Width> src, std::array<std::uint8_t, Width> dst,
                    std::uint16_t sport, std::uint16_t dport, std::string_view payload) -> std::vector<std::uint8_t> {
        Bytes bytes{reinterpret_cast<std::uint8_t const*>(payload.data()), payload.size()};
        if constexpr (Width == 4) return packet::make_udp4(src, dst, sport, dport, bytes).value();
        else return packet::make_udp6(src, dst, sport, dport, bytes).value();
    }

    auto test_wireguard_multi_peer_and_on_demand() -> void {
        using namespace wireguard;
        auto now = Clock::time_point{std::chrono::seconds(1000)};
        auto wall = std::chrono::system_clock::now();

        auto const& services = wg_test::services();
        auto random_key = [&]() {
            SecretKey secret;
            require(wireguard::crypto::random(services, secret.writable()), "secure entropy");
            return secret;
        };
        auto cli_priv = random_key();
        wg_test::PrivateKey cli_id(services, SecretKey(cli_priv.view()));
        wg_test::PrivateKey p1_id(services, random_key());
        wg_test::PrivateKey p2_id(services, random_key());
        auto cli_pub = cli_id.public_key(), p1_pub = p1_id.public_key(), p2_pub = p2_id.public_key();
        require(cli_pub && p1_pub && p2_pub, "X25519 keys");
        auto outbound_exp = MultiPeerOutbound::create(services, std::move(cli_priv));
        require(outbound_exp.has_value(), "create MultiPeerOutbound");
        auto& outbound = **outbound_exp;

        EndpointAddress ep1{4, {198, 51, 100, 11}, 51820};
        EndpointAddress ep2{4, {198, 51, 100, 22}, 51821};
        EndpointAddress cli_ep{4, {198, 51, 100, 1}, 40000};

        // Peer 1: always-active for 10.10.0.0/16; Peer 2: on-demand (idle 30s) for 10.10.5.0/24 + fd11::/64 (more specific!).
        OutboundPeerSpec spec1{
            .peer_public = *p1_pub,
            .endpoint = ep1,
            .allowed_ips = {{4, {10, 10, 0, 0}, 16}},
            .on_demand = false,
        };
        constexpr std::array<std::uint8_t, 3> warp_tag{0x11, 0x22, 0x33};
        auto warp_prof = ReservedProfile::create(Provider::warp, warp_tag);
        require(warp_prof.has_value(), "WARP reserved profile");
        OutboundPeerSpec spec2{
            .peer_public = *p2_pub,
            .endpoint = ep2,
            .allowed_ips = {{4, {10, 10, 5, 0}, 24}, {6, {0xfd, 0x11}, 64}},
            .reserved = *warp_prof,
            .on_demand = true,
            .idle_timeout = std::chrono::seconds(30),
        };
        auto h1 = outbound.add_peer(std::move(spec1), now);
        auto h2 = outbound.add_peer(std::move(spec2), now);
        require(h1 && h2, "added both WireGuard peers");
        require(outbound.peer_state(*h1) == PeerActivationState::waking, "peer1 eager waking");
        require(outbound.peer_state(*h2) == PeerActivationState::asleep, "peer2 on-demand starts asleep");

        auto third = wg_test::PrivateKey(services, random_key()).public_key();
        require(third.has_value(), "third peer identity");
        auto rejected=outbound.add_peer(OutboundPeerSpec{.peer_public=*third,.endpoint=ep2,
            .allowed_ips={{4,{10,10,5,0},24}},.mtu=0},now);
        require(!rejected && outbound.stats().peer_count==2, "failed registration leaves peer set unchanged");
        // Create real remote responder Endpoints for Peer 1 and Peer 2.
        EndpointConfig remote1_cfg{.peer_public = *cli_pub, .allowed_ips = {{4, {10, 10, 0, 1}, 32}}, .peer = cli_ep};
        EndpointConfig remote2_cfg{.peer_public = *cli_pub, .allowed_ips = {{4, {10, 10, 5, 1}, 32}, {6, {0xfd, 0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 128}}, .peer = cli_ep};
        std::optional<Endpoint> remote1, remote2;
        require(Endpoint::emplace_into(remote1, std::move(p1_id), std::move(remote1_cfg)).has_value(), "remote1");
        require(Endpoint::emplace_into(remote2, std::move(p2_id), std::move(remote2_cfg)).has_value(), "remote2");

        std::vector<OutboundDatagram> tx;
        auto handshake = [&](PeerHandle peer, Endpoint& remote, EndpointAddress source) {
            auto const& dg = tx.front();
            require(dg.peer == peer && dg.kind == OutboundKind::initiation, "handshake selected peer");
            for (auto const& packet : tx) require(outbound.complete_send(packet, true, now), "send completion");
            require(!outbound.complete_send(dg, true, now), "duplicate completion rejected");
            auto clean = dg.bytes;
            clean[1] = clean[2] = clean[3] = 0;
            require(remote.receive(clean, cli_ep, true, now).has_value(), "remote receive");
            auto poll = remote.poll(now);
            require(poll && poll->handshake, "remote response requested");
            wg_test::PrivateKey eph(services, random_key());
            auto reply = remote.respond(*poll->handshake, 0x123400, std::move(eph), now);
            require(reply && remote.complete_send(reply->serial, true, now), "remote send");
            require(outbound.receive_udp(reply->bytes, source, now).value_or(false), "accept response");
        };
        require(outbound.poll_tx(now, wall, tx) && tx.size() == 1 && !outbound.stats().tx_datagrams,
                "only eager peer initiates and polling does not confirm delivery");
        handshake(*h1, *remote1, ep1);
        require(outbound.peer_state(*h1) == PeerActivationState::active, "peer1 active after handshake");
        require(outbound.peer_state(*h2) == PeerActivationState::asleep, "peer2 still asleep");

        // Enqueue IPv4 packet to 10.10.5.99 -> longest-prefix match routes to on-demand Peer 2 & wakes it!
        auto pkt_p2 = udp_packet<4>({10, 10, 5, 1}, {10, 10, 5, 99}, 12345, 443, "hello-p2");
        auto routed = outbound.enqueue_ip(pkt_p2, now);
        require(routed && *routed == *h2, "LPM 10.10.5.0/24 beats 10.10.0.0/16 -> peer2");
        require(outbound.peer_state(*h2) == PeerActivationState::waking, "peer2 woke up on first packet");

        require(outbound.poll_tx(now, wall, tx) && !tx.empty(), "wake peer2");
        auto it = std::ranges::find(tx, *h2, &OutboundDatagram::peer);
        require(it != tx.end(), "peer2 initiation");
        std::iter_swap(tx.begin(), it);
        require(std::ranges::equal(std::span(tx[0].bytes).subspan(1, 3), warp_tag), "peer2 reserved bytes");
        handshake(*h2, *remote2, ep2);
        require(outbound.peer_state(*h2) == PeerActivationState::active, "peer2 active after handshake");

        // Poll queued data packet out to peer2 and send an IPv6 reply back!
        require(outbound.poll_tx(now, wall, tx) && tx.size() == 1 && tx[0].peer == *h2 &&
                tx[0].kind == OutboundKind::data && outbound.complete_send(tx[0], true, now), "peer2 data");
        {
            auto clean = tx[0].bytes;
            clean[1] = clean[2] = clean[3] = 0;
            auto r2 = remote2->receive(clean, cli_ep, true, now);
            require(r2 && r2->packet == pkt_p2, "remote2 decrypted queued packet from client");
        }

        // Send IPv6 reply from remote2 back to client; verify client decrypts and enforces RPF.
        auto reply_v6 = udp_packet<16>(
            {0xfd, 0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9},
            {0xfd, 0x11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
            443, 12345, "reply-v6");
        require(wg_test::enqueue(*remote2, reply_v6, now).has_value(), "remote2 enqueue IPv6 reply");
        auto r2_poll = remote2->poll(now);
        require(r2_poll && r2_poll->datagram, "remote2 seal IPv6 reply");
        require(remote2->complete_send(r2_poll->datagram->serial, true, now).has_value(), "remote2 complete");
        auto rx_ok = outbound.receive_udp(r2_poll->datagram->bytes, ep2, now);
        require(rx_ok && *rx_ok, "outbound accepted remote2 IPv6 packet");
        auto const& delivered = outbound.received();
        require(delivered.size() == 1 && delivered.front().peer == *h2 && delivered.front().ip_packet == reply_v6,
                "IPv6 reply delivered");
        outbound.consume_rx(1);
        require(delivered.empty(), "consuming the received prefix retires it");

        // Advance clock past peer2's 30s idle_timeout -> peer2 transitions cleanly back to asleep!
        auto later = now + std::chrono::seconds(35);
        auto sent = outbound.stats().tx_datagrams;
        require(outbound.enqueue_ip(pkt_p2, now) && outbound.poll_tx(now, wall, tx) && tx.size() == 1,
                "prepare failed send");
        require(outbound.complete_send(tx[0], false, now) && outbound.stats().tx_datagrams == sent &&
                outbound.stats().tx_failed == 1, "failed send counted separately");
        require(outbound.enqueue_ip(pkt_p2, now) && outbound.poll_tx(now, wall, tx) == now + std::chrono::seconds(1)
                && tx.empty(), "next send waits for backoff");
        require(outbound.poll_tx(now + std::chrono::seconds(1), wall, tx) && tx.size() == 1 &&
                outbound.complete_send(tx[0], true, now + std::chrono::seconds(1)), "resume after failure");
        auto tx_idle = outbound.poll_tx(later, wall + std::chrono::seconds(35), tx);
        require(tx_idle.has_value(), "poll_tx after idle timeout");
        require(outbound.peer_state(*h2) == PeerActivationState::asleep, "on-demand peer2 returned to asleep");
        require(outbound.peer_state(*h1) == PeerActivationState::active, "always-on peer1 stayed active");
        auto st = outbound.stats();
        require(st.wakes == 1 && st.sleeps == 1 && st.asleep_peers == 1 && st.active_peers == 1, "on-demand stats");

        // Second wake after idle-sleep!
        auto pkt_wake2 = udp_packet<4>({10, 10, 5, 1}, {10, 10, 5, 88}, 22222, 443, "wake-again");
        require(outbound.enqueue_ip(pkt_wake2, later).has_value(), "re-wake peer2");
        require(outbound.peer_state(*h2) == PeerActivationState::waking && outbound.stats().wakes == 2, "second wake recorded");
        require(outbound.poll_tx(later, wall + std::chrono::seconds(35), tx) && !tx.empty(), "second initiation");
        auto pending = std::ranges::find(tx, *h2, &OutboundDatagram::peer);
        require(pending != tx.end() && outbound.output_valid(*pending), "second wake outstanding");
        require(pending->instance.slot==h2->slot && pending->instance.generation>h2->generation,
                "second wake rotates generation in the same receiver slot");
        require(outbound.update_peer_endpoint(*h2, ep1) && !outbound.complete_send(*pending, true, later),
                "old path send invalidated");
        require(!outbound.update_peer_endpoint(*h1, EndpointAddress{4, {1, 2, 3, 4}, 0}).has_value(), "P2-5 reject port 0");
        outbound.close();
    }
}
