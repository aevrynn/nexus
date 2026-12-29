namespace {
    auto test_discovery_reset() -> void {
        using namespace std::chrono_literals;
        namespace disco = tailscale::discovery;
        namespace stun = tailscale::stun;
        disco::Key node{};
        disco::Address server{4,{192,0,2,53},3478}, mapped{4,{198,51,100,1},4321};
        disco::Paths paths(node, false, server);
        auto now = disco::Clock::now();
        std::optional<stun::Transaction> tx;
        auto send = [&](auto const&, auto bytes) {
            if (auto request = stun::parse_message(bytes)) tx = request->transaction;
            return true;
        };
        paths.poll(now, send);
        require(tx.has_value(), "STUN request sent");
        auto reply = stun::encode_response(*tx, mapped);
        require(reply && paths.receive(server, reply->view(), now + 1ms, send) &&
                paths.mapped_endpoint() == mapped, "matching STUN reply");
        tx.reset();
        paths.poll(now + 4s, send);
        require(tx.has_value(), "STUN refresh sent");
        auto stale = stun::encode_response(*tx, mapped);
        paths.clear();
        require(stale && paths.receive(server, stale->view(), now + 4001ms, send) &&
                !paths.mapped_endpoint(), "late STUN reply cannot restore revoked mapping");
        tx.reset();
        paths.poll(now + 4002ms, send);
        require(tx.has_value(), "reprobe immediately after reset");
    }

    auto test_tailscale_reply_table() -> void {
        using namespace std::chrono_literals;
        namespace tun = tailscale::wireguard_tun::detail;
        auto now = std::chrono::steady_clock::now();
        tun::ReplyTable replies;
        using Match = tun::ReplyTable::Match;
        wireguard::routing::PeerHandle first{1, 1}, second{2, 1}, reused{1, 2};
        auto accepts = [&](tun::Flow const& packet, auto at) {
            return replies.match(packet, first, at, true) == Match::accepted;
        };
        tun::Flow flow{};
        flow.source.family = flow.destination.family = 4;
        flow.source.bytes[0] = 10;
        flow.destination.bytes[0] = 100;
        flow.protocol = 17;
        flow.destination_port = 443;
        // Active flows survive table growth and hash collisions.
        for (unsigned i = 1; i <= 2048; ++i) {
            flow.source_port = static_cast<std::uint16_t>(i);
            replies.remember(flow, first, now);
            replies.remember(flow, first, now);
        }
        for (unsigned i = 1; i <= 2048; ++i) {
            flow.source_port = static_cast<std::uint16_t>(i);
            require(accepts(flow.reverse(), now + 29s), "active reply survives table growth");
        }
        require(!accepts(flow, now), "outbound tuple is not the reverse flow");
        require(!accepts(flow.reverse(), now + 59s), "UDP reply expires at refreshed deadline");
        flow.protocol = 6;
        replies.remember(flow, first, now);
        auto other = flow;
        other.destination.bytes.back() = 1;
        require(!accepts(other.reverse(), now), "reply requires the full address");
        require(accepts(flow.reverse(), now + 299s), "TCP reply TTL");
        replies.clear();
        require(!accepts(flow.reverse(), now + 300s), "clear withdraws prior replies");
        replies.remember(other, first, now);
        require(accepts(other.reverse(), now), "first insert after clear");
        require(replies.match(other.reverse(), second, now + 250s, true) == Match::wrong_peer &&
                replies.match(other.reverse(), reused, now + 255s, true) == Match::wrong_peer,
                "same tuple on wrong peer or reused slot cannot become an ACL candidate");
        require(replies.match(other.reverse(), first, now + 280s, false) == Match::accepted &&
                !accepts(other.reverse(), now + 300s), "prechecks and wrong peers never extend TTL");
        replies.remember(other, first, now);
        replies.remember(other, second, now);
        require(replies.match(other.reverse(), first, now, true) == Match::wrong_peer &&
                replies.match(other.reverse(), second, now, true) == Match::accepted,
                "successful reassignment supersedes the old reply peer");
        replies.remember(flow, first, now);
        replies.forget(second);
        require(replies.match(other.reverse(), second, now, true) == Match::missing && accepts(flow.reverse(), now),
                "path withdrawal removes only that peer's reply authorization");
    }
}
