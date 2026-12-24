namespace {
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
