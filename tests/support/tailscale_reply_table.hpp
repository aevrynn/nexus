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
        tun::Flow flow{};
        flow.source.family = flow.destination.family = 4;
        flow.source.bytes[0] = 10;
        flow.destination.bytes[0] = 100;
        flow.protocol = 17;
        flow.destination_port = 443;
        // Keep the complete FIFO window through multiple wraps and hash collisions.
        for (unsigned i = 1; i <= 2048; ++i) {
            flow.source_port = static_cast<std::uint16_t>(i);
            replies.remember(flow, now);
            replies.remember(flow, now);
        }
        for (unsigned i = 1; i <= 2048; ++i) {
            flow.source_port = static_cast<std::uint16_t>(i);
            require(replies.accepts(flow.reverse(), now + 29s) == (i > 1536), "reply window after wrap");
        }
        require(!replies.accepts(flow, now), "outbound tuple is not the reverse flow");
        require(!replies.accepts(flow.reverse(), now + 59s), "UDP reply expires at refreshed deadline");
        flow.protocol = 6;
        replies.remember(flow, now);
        auto other = flow;
        other.destination.bytes.back() = 1;
        require(!replies.accepts(other.reverse(), now), "reply requires the full address");
        require(replies.accepts(flow.reverse(), now + 299s), "TCP reply TTL");
        replies.clear();
        require(!replies.accepts(flow.reverse(), now + 300s), "clear withdraws prior replies");
        replies.remember(other, now);
        require(replies.accepts(other.reverse(), now), "first insert after clear");
    }
}
