import std;
import net.datagram_frame;
import net.packet_channel;
import plugin.vless.wire;
import plugin.vless.datagram;
import plugin.vless.association;
#include "xudp_fixture.hpp"

namespace x = xudp_fixture;
using Bytes = std::vector<std::uint8_t>;

auto main() -> int {
    x::Address a{x::Family::ipv4, {127,0,0,1}, 4, 53};
    auto b = a;
    b.port = 54;
    x::Address name{x::Family::domain, {'a','.','i','o'}, 4, 53};
    Bytes payload{7}, wire;
    net::PacketCodec sessions(x::transport(), nullptr, NX_ASSOC_LISTEN, 2);
    auto receive = [&](x::Frame const& frame) { return x::feed(sessions, frame); };
    auto request = [&](nx_association e, x::Address const& target) {
        e.peer = net::packet_destination(target);
        return e;
    };
    auto named = receive({7,x::Kind::open,true,false,name,{},payload});
    if (!named || !(named->event.flags & NX_ASSOC_OPEN)) return 1;
    auto reply = request(named->event, a);
    if (sessions.accepts(reply) || !sessions.sent(reply) || !sessions.accepts(reply)) return 2;
    auto result = sessions.encode(reply, payload, wire);
    if (!result) return 3;
    auto implicit = x::parse(result->wire);
    if (!implicit || implicit->packet.target) return 4;
    auto other = a;
    other.bytes[3] = 2;
    if (sessions.accepts(request(reply, other)) ||
        !receive({7,x::Kind::data,true,false,other,{},payload})) return 5;
    result = sessions.encode(reply, payload, wire);
    if (!result) return 6;
    auto addressed = x::parse(result->wire);
    if (!addressed || addressed->address() != a || !receive({7,x::Kind::end})) return 7;
    auto replacement = receive({7,x::Kind::open,true,false,name,{},payload});
    if (!replacement || sessions.accepts(reply) || sessions.accepts(request(replacement->event,a)) ||
        sessions.retire(7, reply.generation) || !sessions.retire(7,replacement->event.generation)) return 8;
    auto first = receive({1,x::Kind::open,true,false,a,{},payload});
    if (!first || first->status != NX_READY || !(first->event.flags & NX_ASSOC_PAYLOAD) ||
        net::packet_address(first->event.peer) != a || sessions.accepts(first->event) || !sessions.sent(first->event) ||
        !sessions.accepts(first->event) || sessions.accepts(request(first->event,b))) return 9;
    auto duplicate = receive({1,x::Kind::open,true,false,a,{},payload});
    if (!duplicate || duplicate->status != NX_ASSOC_DUPLICATE) return 10;
    auto second = receive({2,x::Kind::open,false,false,b});
    if (!second || (second->event.flags & NX_ASSOC_PAYLOAD) || !sessions.sent(second->event)) return 11;
    auto limited = receive({3,x::Kind::open,false,false,a});
    if (!limited || limited->status != NX_ASSOC_FULL || !(limited->event.flags & NX_ASSOC_CONTROL) ||
        !(limited->event.flags & NX_ASSOC_ERROR)) return 12;
    auto changed = receive({1,x::Kind::data,true,false,b,{},payload});
    if (!changed || changed->status != NX_READY || net::packet_address(changed->event.peer) != b ||
        !sessions.sent(changed->event) || sessions.accepts(request(second->event,a))) return 13;
    auto ended = receive({1,x::Kind::end,true,true,{},{},payload});
    if (!ended || !(ended->event.flags & NX_ASSOC_END) || sessions.accepts(first->event)) return 14;
    auto reopened = receive({1,x::Kind::open,true,false,a,{},payload});
    if (!reopened || reopened->event.generation == first->event.generation ||
        sessions.sent(first->event) || sessions.accepts(reopened->event)) return 15;
    auto unknown = receive({9,x::Kind::data,true,false,{},{},payload});
    auto ignored = receive({0,x::Kind::keepalive});
    if (!unknown || unknown->status != NX_ASSOC_UNKNOWN || !ignored || ignored->status != NX_ASSOC_SKIP ||
        !receive({1,x::Kind::end})) return 16;
    auto global = receive({3,x::Kind::open,true,false,a,1,payload});
    if (!global || global->event.handover != 1 || !receive({3,x::Kind::end})) return 17;
    auto empty = receive({3,x::Kind::open,true,false,a,0,{}});
    if (!empty || !(empty->event.flags & NX_ASSOC_PAYLOAD) || empty->event.payload_size) return 18;
    auto grant = [&](std::uint16_t port) {
        auto target = a;
        target.port = port;
        return request(empty->event, target);
    };
    for (std::uint16_t port = 1000; port < 1065; ++port)
        if (!sessions.sent(grant(port))) return 19;
    if (sessions.accepts(grant(1000)) || !sessions.accepts(grant(1064)) ||
        !sessions.sent(grant(1064)) || !sessions.sent(grant(1065)) || sessions.accepts(grant(1001)) ||
        !sessions.accepts(grant(1064)) || !sessions.accepts(grant(1065))) return 20;
    net::PacketCodec many(x::transport(), nullptr, NX_ASSOC_LISTEN, 0);
    for (std::uint16_t i = 1; i <= 300; ++i) {
        auto opened = x::feed(many, {i,x::Kind::open,false,false,a});
        if (!opened || !(opened->event.flags & NX_ASSOC_OPEN) || !many.sent(opened->event)) return 21;
    }
    for (std::uint16_t i = 1; i <= 300; ++i) {
        auto event = x::feed(many, {i,x::Kind::data,true,false,a,{},payload});
        if (!event || !many.accepts(event->event) || !many.retire(i, event->event.generation)) return 22;
    }
    net::PacketCodec routed(x::transport(), nullptr, NX_ASSOC_ROUTED, 0);
    for (std::uint16_t i = 1; i <= 300; ++i) {
        auto target = a;
        target.port = i;
        if (!x::feed(routed,{i,x::Kind::open,true,false,target,{},payload})) return 23;
    }
    for (std::uint16_t i = 1; i <= 300; ++i) {
        auto encoded = routed.encode(grant(i), payload, wire);
        if (!encoded) return 24;
        auto reply_frame = x::parse(encoded->wire);
        if (!reply_frame || reply_frame->packet.id != i || !x::feed(routed,{i,x::Kind::end})) return 25;
    }
    std::println("XUDP server generation, bounded and unbounded grants and routed address lookup passed");
}
