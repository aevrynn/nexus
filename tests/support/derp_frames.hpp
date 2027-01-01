#pragma once
#include "derp_fixture.hpp"

namespace derp_fixture {
    auto relay_packets() -> void {
        Service relay("max-peers=2");
        auto alice = make_key(), bob = make_key();
        auto a = relay.open(1), b = relay.open(2);
        relay.login(a, alice);
        require(relay.messages.size() == 1 && relay.messages[0].id == 1);
        relay.login(b, bob);
        require(relay.messages.size() == 1 && relay.messages[0].id == 2);
        require(relay.stats().active_peers == 2);

        auto excess = relay.open(3);
        require(relay.step(excess, make_login(make_key(), relay.server)) < 0);
        excess.reset();
        Buffer payload{0xde, 0xad, 0xbe, 0xef};
        auto packet = wire::encode_packet(wire::Type::send_packet, public_key(bob), payload);
        require(packet && relay.step(a, *packet) == NX_READY);
        require(relay.messages.size() == 1 && relay.messages[0].id == 2);
        auto received = wire::parse_packet(relay.messages[0].frame());
        require(received && received->peer == public_key(alice) && std::ranges::equal(received->bytes, payload));

        std::array<std::uint8_t, 8> token{1, 2, 3, 4, 5, 6, 7, 8};
        auto ping = wire::encode_ping(wire::Type::ping, token);
        require(ping);
        auto pair = *packet;
        pair.insert(pair.end(), ping->begin(), ping->end());
        require(relay.step(a, pair) == NX_READY && relay.messages.size() == 2);
        auto pong = wire::parse_ping(relay.messages[1].frame(), wire::Type::pong);
        require(pong && *pong == token && relay.stats().probes_replied == 1);
        require(relay.stats().messages_forwarded == 2);

        relay.full = true;
        require(relay.step(a, *packet) == NX_READY && relay.messages.empty());
        relay.full = false;
        require(relay.stats().messages_dropped == 1);

        // A duplicate may replace the old connection even at the peer cap.
        auto replacement = relay.open(4);
        relay.login(replacement, bob);
        require(relay.messages.size() == 2 && relay.messages[0].id == 2 && relay.messages[0].finish);
        require(relay.messages[0].frame().type == wire::Type::health && relay.messages[1].id == 4);
        require(relay.step(a, *packet) == NX_READY && relay.messages.size() == 1 && relay.messages[0].id == 4);
        relay.messages.clear();
        b.reset();
        require(relay.messages.empty() && relay.stats().active_peers == 2);
        require(relay.step(a, *packet) == NX_READY && relay.messages.size() == 1 && relay.messages[0].id == 4);
        require(relay.stats().messages_forwarded == 4);
        relay.messages.clear();
        replacement.reset();
        require(relay.messages.size() == 1 && relay.messages[0].id == 1 && relay.stats().active_peers == 1);
        auto gone = wire::parse_peer_gone(relay.messages[0].frame());
        require(gone && gone->peer == public_key(bob) && gone->reason == 1);
        require(relay.step(a, *packet) == NX_READY && relay.messages.empty());
        require(relay.stats().messages_dropped == 2);
    }

    // Exercise rehashing and removal from the middle of both adjacency lists.
    // Every remaining sender must receive one notification per departure.
    auto departure_notifications() -> void {
        constexpr std::size_t count = 12;
        Service relay("max-peers=0");
        std::array<wire::Key, count> peers;
        std::vector<Session> sessions;
        for (std::size_t i = 0; i != count; ++i) {
            auto key = make_key();
            peers[i] = public_key(key);
            relay.login(sessions.emplace_back(relay.open(i + 1)), key);
        }
        for (std::size_t i = 0; i != count; ++i) {
            auto packet = wire::encode_packet(wire::Type::send_packet, peers[i], {});
            require(packet);
            for (auto const& session : sessions) {
                require(relay.step(session, *packet) == NX_READY);
                require(relay.messages.size() == 1 && relay.messages[0].id == i + 1);
            }
        }
        for (std::size_t step = 0; step != count; ++step) {
            auto departing = step * 5 % count;
            relay.messages.clear();
            sessions[departing].reset();
            std::array<bool, count> seen{};
            for (auto const& message : relay.messages) {
                require(message.id && message.id <= count && !seen[message.id - 1]);
                auto gone = wire::parse_peer_gone(message.frame());
                require(gone && gone->peer == peers[departing] && gone->reason == 1);
                seen[message.id - 1] = true;
            }
            for (std::size_t i = 0; i != count; ++i) require(seen[i] == bool(sessions[i]));
            require(relay.stats().active_peers == count - step - 1);

            // Exercise the shifted public-key index, including the gap. Each
            // live target must still receive exactly one copy after removal.
            auto sender = std::ranges::find_if(sessions, [](auto const& s) { return bool(s); });
            if (sender == sessions.end()) break;
            for (std::size_t i = 0; i != count; ++i) {
                auto packet = wire::encode_packet(wire::Type::send_packet, peers[i], {});
                require(packet && relay.step(*sender, *packet) == NX_READY);
                if (sessions[i]) require(relay.messages.size() == 1 && relay.messages[0].id == i + 1);
                else require(relay.messages.empty());
            }
        }
        relay.tick(::relay::plugin::key_services()->host->monotonic_ms());
        require(relay.messages.empty() && relay.stats().active_peers == 0);
    }

    auto fragmented_frames() -> void {
        Service relay("max-peers=2");
        auto alice = make_key(), bob = make_key();
        auto a = relay.open(1), b = relay.open(2);
        relay.login(a, alice);
        relay.login(b, bob);
        auto sender = public_key(alice);
        Buffer payload{0, 0x42, 0xff};
        auto packet = wire::encode_packet(wire::Type::send_packet, public_key(bob), payload);
        std::array<std::uint8_t, 8> token{1, 3, 5, 7, 0, 2, 4, 6};
        auto pong = wire::encode_ping(wire::Type::pong, token);
        auto ping = wire::encode_ping(wire::Type::ping, token);
        require(packet && ping && pong);
        auto part = [&](Bytes bytes) {
            require(relay.step(a, bytes) == NX_READY && relay.messages.empty());
        };
        auto delivery = [&](Message const& message) {
            auto frame = wire::parse_packet(message.frame());
            require(message.id == 2 && frame && frame->peer == sender && std::ranges::equal(frame->bytes, payload));
        };
        auto echo = [&](Message const& message) {
            require(message.id == 1 && message.data == *pong);
        };

        // Split every boundary, including the exact header and key lengths.
        // Reuse the borrowed storage before resuming with a coalesced Ping.
        auto combined = *packet;
        combined.append_range(*ping);
        for (std::size_t i = 1; i != packet->size(); ++i) {
            Buffer prefix(combined.begin(), combined.begin() + i);
            part(prefix);
            std::ranges::fill(prefix, 0);
            require(relay.step(a, Bytes(combined).subspan(i)) == NX_READY && relay.messages.size() == 2);
            delivery(relay.messages[0]);
            echo(relay.messages[1]);
        }

        // An extension tail must be fully consumed before Pong. Only the
        // original eight bytes are echoed, regardless of fragment count.
        Buffer extended(token.begin(), token.end());
        extended.resize(127, 0xaa);
        auto long_ping = wire::encode_frame(wire::Type::ping, extended);
        require(long_ping);
        for (std::size_t i = 0; i + 1 < long_ping->size(); ++i) part(Bytes(*long_ping).subspan(i, 1));
        Buffer tail{long_ping->back()};
        tail.append_range(*packet);
        require(relay.step(a, tail) == NX_READY && relay.messages.size() == 2);
        echo(relay.messages[0]);
        delivery(relay.messages[1]);

        // The server ignores an unknown frame even when its contents look
        // like ordinary DERP frames. The next message begins at the exact
        // declared end. Feed the full limit without an equally large fixture.
        auto ignored = wire::encode_header(static_cast<wire::Type>(0xfe), wire::max_frame_size);
        require(ignored);
        part(Bytes(*ignored).first(3));
        part(Bytes(*ignored).subspan(3));
        std::array<std::uint8_t, 4096> chunk{};
        std::ranges::copy(combined, chunk.begin());
        auto left = wire::max_frame_size;
        while (left > chunk.size()) {
            part(chunk);
            left -= chunk.size();
        }
        Buffer last(chunk.begin(), chunk.begin() + left);
        last.append_range(*ping);
        require(relay.step(a, last) == NX_READY && relay.messages.size() == 1);
        echo(relay.messages[0]);
        auto stats = relay.stats();
        require(stats.messages_forwarded == packet->size() && stats.probes_replied == packet->size() + 1 &&
                stats.messages_dropped == 0);

        // Reject invalid lengths as soon as the header is complete.
        constexpr std::array<std::uint8_t, 5> bad_headers[]{
            {0xfe, 0, 0x10, 0, 1}, // unknown frame over 1 MiB
            {0x12, 0, 0, 0, 7},   // short Ping
            {0x04, 0, 0, 0, 31},  // short destination
            {0x04, 0, 1, 0, 33}   // payload over 64 KiB
        };
        for (auto const& header : bad_headers) {
            auto bad = relay.open(3);
            require(relay.step(bad, Bytes(header).first(4)) == NX_READY);
            require(relay.step(bad, Bytes(header).last(1)) < 0 && relay.consumed == 1 && relay.messages.empty());
        }
    }

    auto changed_destination() -> void {
        Service relay("max-peers=3");
        auto alice = make_key(), bob = make_key(), carol = make_key(), dan = make_key();
        auto a = relay.open(1), b = relay.open(2), c = relay.open(3);
        relay.login(a, alice);
        relay.login(b, bob);
        relay.login(c, carol);
        auto send = [&](Private const& key, std::uint64_t recipient) {
            auto packet = wire::encode_packet(wire::Type::send_packet, public_key(key), {});
            require(packet && relay.step(a, *packet) == NX_READY);
            if (!recipient) require(relay.messages.empty());
            else require(relay.messages.size() == 1 && relay.messages[0].id == recipient &&
                         relay.messages[0].frame().type == wire::Type::recv_packet);
        };
        send(bob, 2);
        send(carol, 3);
        send(bob, 2);
        send(bob, 2);
        // Bob's slot now names Carol. A lookup for Bob must miss.
        b.reset();
        send(bob, 0);
        send(carol, 3);
        // The same transport authenticates a new identity. A previous
        // subscription must never send Carol's traffic to Dan.
        relay.login(c, dan);
        require(relay.messages.size() == 2 && relay.messages[0].id == 1);
        auto gone = wire::parse_peer_gone(relay.messages[0].frame());
        require(gone && gone->peer == public_key(carol));
        send(carol, 0);
        send(dan, 3);
        auto reconnected = relay.open(4);
        relay.login(reconnected, carol);
        send(carol, 4);
        send(dan, 3);
        require(relay.stats().messages_forwarded == 8 && relay.stats().messages_dropped == 2);
    }
}
