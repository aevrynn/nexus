import std;
import net.datagram_frame;
import net.packet_channel;
import plugin.vless.wire;
import plugin.vless.datagram;
import plugin.vless.association;
#include "xudp_fixture.hpp"

namespace x = xudp_fixture;
using Bytes = std::vector<std::uint8_t>;

auto headers() -> bool {
    x::Address target{x::Family::domain, {}, 255, 65535};
    target.bytes.fill('a');
    Bytes payload(65535, 0x5a), wire;
    nx_association request{.handover = 1, .flags = NX_ASSOC_PAYLOAD, .peer = net::packet_destination(target),
                           .payload_size = payload.size()};
    net::PacketCodec client(x::transport(), nullptr, NX_ASSOC_DIAL, 1);
    auto first = client.encode(request, payload, wire);
    constexpr auto header = 2 + 4 + 1 + 3 + 1 + 255 + 8 + 2;
    if (!first || first->wire.size() != header + payload.size()) return false;
    auto parsed = x::parse(first->wire);
    if (!parsed || parsed->address() != target || parsed->packet.handover != 1 ||
        parsed->payload.data() != first->wire.data() + header || !std::ranges::equal(parsed->payload, payload))
        return false;
    net::PacketCodec server(x::transport(), nullptr, NX_ASSOC_LISTEN, 1);
    auto prefix = first->wire.first(3);
    auto suffix = first->wire.subspan(3);
    auto partial = server.receive(prefix);
    if (!partial || *partial || server.at_boundary()) return false;
    auto complete = server.receive(suffix);
    if (!complete || !*complete || !server.at_boundary() || !suffix.empty() ||
        !std::ranges::equal((**complete).payload, payload)) return false;
    if (!client.finish(first->transaction, true)) return false;
    std::array<std::uint8_t, header - 1> short_buffer{};
    short_buffer[0] = 0xaa;
    nx_buffer short_wire{short_buffer.data(), short_buffer.size(), short_buffer.size(), 0};
    if (parsed->packet.prepend(short_wire) || short_buffer[0] != 0xaa) return false;
    payload.push_back(1);
    return !client.encode(request, payload, wire);
}

auto main() -> int {
    if (!headers()) return 24;
    x::Address a{x::Family::ipv4, {127,0,0,1}, 4, 53};
    auto b = a;
    b.port = 54;
    Bytes data{1,2}, storage;
    net::PacketCodec client(x::transport(), nullptr, NX_ASSOC_DIAL, 1);
    auto send = [&](x::Address const& target) {
        nx_association event{.handover = 1, .flags = NX_ASSOC_PAYLOAD, .peer = net::packet_destination(target),
                             .payload_size = data.size()};
        return client.encode(event, data, storage);
    };
    auto receive = [&](x::Address const& target, std::uint16_t flow = 1) {
        auto event = x::feed(client, {flow,x::Kind::data,true,false,target,{},data});
        return event ? event->status : -1;
    };
    auto first = send(a);
    if (!first || !first->transaction || send(a) || receive(a) >= 0) return 1;
    auto parsed = x::parse(first->wire);
    if (!parsed || parsed->packet.id != 1 || parsed->packet.kind != x::Kind::open ||
        parsed->packet.handover != 1 || parsed->address() != a || !std::ranges::equal(parsed->payload, data)) return 2;
    if (client.finish(first->transaction + 1, true) || !client.finish(first->transaction, true)) return 3;
    if (receive(a) != NX_READY || receive(b) != NX_ASSOC_DENIED || receive(a, 2) != NX_ASSOC_UNKNOWN) return 4;
    auto same = send(a);
    if (!same || !client.finish(same->transaction, true)) return 5;
    auto compact = x::parse(same->wire);
    if (!compact || compact->packet.target || compact->packet.kind != x::Kind::data) return 6;
    auto changed = send(b);
    if (!changed || receive(b) >= 0 || !client.finish(changed->transaction, true) ||
        receive(b) != NX_READY) return 7;
    auto implicit = x::feed(client, {1,x::Kind::data,true,false,{},{},data});
    if (!implicit || implicit->status != NX_READY || net::packet_address(implicit->event.peer) != a) return 8;
    for (std::uint16_t port = 100; port < 164; ++port) {
        b.port = port;
        auto tx = send(b);
        if (!tx || !client.finish(tx->transaction, true)) return 9;
    }
    if (receive(a) != NX_ASSOC_DENIED || receive(b) != NX_READY) return 10;
    auto closed = x::feed(client, {1,x::Kind::end,false,true});
    if (!closed || !(closed->event.flags & NX_ASSOC_END) || receive(b) != NX_ASSOC_UNKNOWN) return 11;
    auto next = send(a);
    if (!next || !client.finish(next->transaction, true) || receive(b, 2) != NX_ASSOC_DENIED) return 12;
    auto failed = send(b);
    if (!failed || !client.finish(failed->transaction, false) || send(a) || receive(a, 2) >= 0) return 13;
    net::PacketCodec bounded(x::transport(), nullptr, NX_ASSOC_DIAL, 1);
    nx_association event{.flags = NX_ASSOC_PAYLOAD, .peer = net::packet_destination(a)};
    event.peer.port = 0;
    if (bounded.encode(event, {}, storage)) return 14;
    event.peer.port = a.port;
    for (std::uint32_t i = 1; i <= 65535; ++i) {
        auto item = bounded.encode(event, {}, storage);
        if (!item || !bounded.finish(item->transaction, true)) return 15;
        auto frame = x::parse(item->wire);
        if (!frame || frame->packet.id != i || frame->packet.kind != x::Kind::open) return 16;
        auto end = x::feed(bounded, {frame->packet.id, x::Kind::end});
        if (!end || end->status != NX_READY || !(end->event.flags & NX_ASSOC_END)) return 17;
    }
    auto exhausted = bounded.encode(event, {}, storage);
    if (exhausted || exhausted.error() != net::PacketError::rotate) return 18;
    std::println("XUDP transaction completion, bounded peer grants and ID rotation passed");
}
