#include "../include/nexus/protocol_quic_profile.h"
import std;
import plugin.hysteria2.wire;
import plugin.hysteria2.sessions;
#include "support/hy2_wire.hpp"

namespace h = hy2_plugin;
namespace {
    constexpr auto idle = 300'000'000'000ULL;
    constexpr auto life = 5'000'000'000ULL;

    auto inline_delivery() -> bool {
        h::Sessions sessions;
        h::Fragments assembly;
        std::array<std::uint8_t,3> value{10,20,30};
        auto wire = hy2_test::datagram({7,2,42,1,"x:1",value});
        auto a = hy2_test::datagram({7,4,0,2,"x:1",std::span(value).first(1)});
        auto b = hy2_test::datagram({7,4,1,2,"x:1",std::span(value).last(2)});
        if (!wire || !a || !b) return false;
        auto decoded = h::parse(*wire);
        if (!decoded) return false;
        unsigned seen{}, opened{}, closed{};
        bool valid = true;
        nx_quic_flow owner{};
        bool allow = false;
        auto admit = [&](nx_quic_flow) { ++opened; return allow; };
        auto receive = [&](h::Bytes bytes, std::uint64_t now, bool incoming) {
            auto packet = h::parse(bytes);
            if (!packet) return false;
            auto flow = sessions.acquire(packet->session,now,incoming,admit);
            if (!flow) return false;
            assembly.feed(*flow,*packet,now,incoming,[&](h::Bytes payload) {
                if (!seen) {
                    owner = *flow;
                    valid = payload.data() == decoded->payload.data() && packet->address.data() == decoded->address.data();
                }
                valid &= h::same(*flow,owner) && packet->session == 7 && packet->address == "x:1" &&
                         std::ranges::equal(payload,value);
                ++seen;
            });
            return true;
        };
        if (receive(*wire,1,false) || opened || receive(*wire,1,true) || opened != 1 || seen || sessions.expiry()) return false;
        allow = true;
        if (!receive(*wire,1,true) || !valid || seen != 1 || opened != 2) return false;
        if (!receive(*b,2,true) || !assembly.expiry() || seen != 1 ||
            !receive(*a,3,true) || !valid || seen != 2 || opened != 2 || assembly.expiry()) return false;
        if (!receive(*a,4,true) || !sessions.acquire(7,5,false,admit,owner.generation) ||
            sessions.expiry() != 5 + idle || assembly.expiry() != 4 + life) return false;
        auto close = [&](nx_quic_flow flow) {
            assembly.expire(5 + idle,flow);
            closed += h::same(owner,flow) ? 1 : 100;
        };
        sessions.expire(4 + idle,close);
        if (closed || !assembly.expiry()) return false;
        sessions.expire(5 + idle,close);
        if (closed != 1 || assembly.expiry() || sessions.expiry()) return false;
        auto replacement = sessions.acquire(7,6 + idle,true,admit);
        return replacement && !h::same(*replacement,owner) &&
               !sessions.acquire(7,6 + idle,false,admit,owner.generation) &&
               sessions.acquire(7,6 + idle,false,admit,replacement->generation) &&
               !receive(*wire,5 + idle,true);
    }

    auto cached_header() -> bool {
        h::Transmitter sender;
        std::string address(80,'a');
        std::array<std::uint8_t,255> bytes{};
        std::iota(bytes.begin(),bytes.end(),std::uint8_t{0});
        if (sender.submit(123,address,bytes,91) != NX_QUIC_PENDING) return false;
        auto const original = address;
        address[0] = 'b';
        nx_quic_bytes header{}, payload{};
        for (std::size_t i = 0; i < bytes.size(); ++i) {
            if (sender.pending(header,payload) != NX_QUIC_OK || payload.data != bytes.data() + i || payload.size != 1) return false;
            auto expected = hy2_test::datagram({123,1,static_cast<std::uint8_t>(i),255,original,{}});
            if (!expected || !std::ranges::equal(h::Bytes(header.data,header.size),*expected) ||
                sender.submit(124,address,bytes,91) != NX_QUIC_BLOCKED) return false;
            auto saved = header.data;
            if (sender.pending(header,payload) != NX_QUIC_OK || header.data != saved ||
                !std::ranges::equal(h::Bytes(header.data,header.size),*expected) ||
                sender.accepted() != (i + 1 == bytes.size() ? NX_QUIC_OK : NX_QUIC_PENDING)) return false;
        }
        return sender.pending(header,payload) == NX_QUIC_ERROR && sender.accepted() == NX_QUIC_ERROR;
    }

    auto round_trips() -> bool {
        std::array<std::uint8_t,65000> payload{};
        for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i * 73);
        h::Fragments assembly;
        for (auto size : {0u,1u,1100u,65000u}) {
            auto data = std::span(payload).first(size);
            auto packets = hy2_test::fragment(0,"[::1]:53",data,1150);
            if (packets.empty()) return false;
            unsigned seen{};
            for (auto const& wire : packets | std::views::reverse) {
                auto part = h::parse(wire);
                if (seen || !part || part->session || part->address != "[::1]:53") return false;
                assembly.feed({0,1},*part,1,false,[&](h::Bytes result) {
                    seen += std::ranges::equal(result,data) ? 1 : 100;
                });
            }
            if (seen != 1 || assembly.expiry()) return false;
        }
        h::Transmitter sender;
        if (sender.submit(0,"example.test:53",payload,1150) != NX_QUIC_PENDING) return false;
        nx_quic_bytes header{}, data{};
        if (sender.pending(header,data) != NX_QUIC_OK) return false;
        std::vector<std::uint8_t> wire(header.data,header.data + header.size);
        wire.insert(wire.end(),data.data,data.data + data.size);
        auto p = h::parse(wire);
        if (!p) return false;
        assembly.feed({0,1},*p,1,false,[](h::Bytes) {});
        if (assembly.expiry() != 1 + life) return false;
        assembly.expire(1 + life);
        if (assembly.expiry() != 1 + 2 * life) return false;
        assembly.expire(1 + 2 * life);
        sender.cancel();
        return !assembly.expiry() && sender.pending(header,data) == NX_QUIC_ERROR &&
               sender.submit(0,"x:1",{},1150) == NX_QUIC_PENDING && sender.accepted() == NX_QUIC_OK;
    }
}

auto main() -> int {
    if (!inline_delivery()) return 1;
    if (!cached_header()) return 2;
    if (!round_trips()) return 3;
    std::println("Hy2 UDP admission, empty/65000B reverse fragments, lease stability, expiry, generation and cancel passed");
}
