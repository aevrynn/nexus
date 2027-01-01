import std;
import net.datagram_frame;
import net.packet_channel;
import plugin.vless.wire;
import plugin.vless.datagram;
import plugin.vless.association;
#include "xudp_fixture.hpp"

namespace x = xudp_fixture;
using Bytes = std::vector<std::uint8_t>;

auto hex(std::string_view text) -> Bytes {
    auto digit=[](char c) { return c<='9' ? c-'0' : c-'a'+10; };
    Bytes out;
    for (std::size_t i=0; i<text.size(); i+=2) out.push_back(digit(text[i])*16 + digit(text[i+1]));
    return out;
}

auto main(int argc, char** argv) -> int {
    x::Address ipv4{x::Family::ipv4, {192,0,2,1}, 4, 443};
    x::Address ipv6{x::Family::ipv6, {0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1}, 16, 5353};
    auto handover = std::bit_cast<std::uint64_t>(std::array<std::uint8_t,8>{1,2,3,4,5,6,7,8});
    auto hello = nexus::vless::bytes("hello");
    auto world = nexus::vless::bytes("world");
    std::array frames{x::Frame{0,x::Kind::open,true,false,ipv4,handover,hello},
                      x::Frame{0,x::Kind::data,true,false,ipv6,{},world},
                      x::Frame{0,x::Kind::data,true,false,{},{},nexus::vless::bytes("end")}};
    std::array vectors{hex("0014000001010201bb01c00002010102030405060708000568656c6c6f"),
                       hex("0018000002010214e90320010db80000000000000000000000010005776f726c64"),
                       hex("0004000002010003656e64")};
    for (std::size_t i=0; i<frames.size(); ++i) {
        auto wire = x::encode(frames[i]);
        if (!wire || *wire != vectors[i]) return 1;
        if (argc == 2 && std::string_view(argv[1]) == "--vectors") {
            for (auto byte : *wire) std::print("{:02x}", byte);
            std::println("");
            continue;
        }
        auto parsed = x::parse(*wire);
        if (!parsed || parsed->consumed != wire->size() || parsed->packet.handover != frames[i].handover ||
            !std::ranges::equal(parsed->payload, frames[i].payload)) return 2;
        for (std::size_t n = 0; n < wire->size(); ++n) {
            auto head = net::PacketInput(*wire).first(n), tail = net::PacketInput(*wire).subspan(n);
            auto result = x::parse(head);
            if (result || result.error() != nexus::vless::Error::incomplete) return 3;
            net::PacketCodec decoder(x::transport(), nullptr, NX_ASSOC_LISTEN, 1);
            if (i && !x::feed(decoder, frames[0])) return 4;
            auto p = decoder.receive(head);
            if (!p || *p || !head.empty()) return 5;
            auto q = decoder.receive(tail);
            if (!q || !*q || !tail.empty() || (**q).status != NX_READY || !decoder.at_boundary() ||
                !std::ranges::equal((**q).payload, frames[i].payload)) return 6;
        }
    }
    if (argc == 2) return 0;
    Bytes merged = vectors[0];
    merged.append_range(vectors[1]);
    net::PacketInput input(merged);
    net::PacketCodec decoder(x::transport(), nullptr, NX_ASSOC_LISTEN, 1);
    auto one = decoder.receive(input);
    if (!one || !*one || input.size() != vectors[1].size() || net::packet_address((**one).event.peer) != ipv4 ||
        !std::ranges::equal((**one).payload, hello)) return 7;
    auto two = decoder.receive(input);
    if (!two || !*two || !input.empty() || net::packet_address((**two).event.peer) != ipv6 ||
        !std::ranges::equal((**two).payload, world)) return 8;
    x::Address domain{x::Family::domain, {}, 11, 53};
    std::ranges::copy(std::string_view("example.org"), domain.bytes.begin());
    auto empty = x::encode({42,x::Kind::open,true,false,domain});
    if (!empty) return 9;
    auto message = x::parse(*empty);
    if (!message || message->address() != domain || !message->packet.payload ||
        !message->payload.empty() || message->packet.id != 42) return 10;
    auto close = x::encode({42,x::Kind::end,false,true});
    if (!close) return 11;
    auto final = x::parse(*close);
    if (!final || final->packet.kind != x::Kind::end || !final->packet.failed) return 12;
    for (auto [index, value] : {std::pair{1u,3u},{6u,1u},{5u,128u},{4u,0u},{0u,3u}}) {
        auto bad = vectors.front();
        bad[index] = static_cast<std::uint8_t>(value);
        auto result = x::parse(bad);
        if (result || result.error() != nexus::vless::Error::malformed) return 13;
    }
    Bytes payload(65535, 7);
    auto large = x::encode({1,x::Kind::data,true,false,{},{},payload});
    if (!large) return 14;
    auto maximum = x::parse(*large);
    if (!maximum || maximum->payload.size() != payload.size()) return 15;
    payload.push_back(1);
    if (x::encode({1,x::Kind::data,true,false,{},{},payload})) return 16;
    std::println("XUDP frame vectors, metadata boundaries and split input passed");
}
