#include "../include/nexus/protocol_quic_profile.h"
import std;
import plugin.hysteria2.wire;
import plugin.hysteria2.sessions;
#include "support/hy2_wire.hpp"

namespace h = hy2_plugin;
constexpr auto idle = 300'000'000'000ULL;
constexpr auto life = 5'000'000'000ULL;
constexpr std::size_t budget = 32u << 20;
constexpr auto admit = [](nx_quic_flow) { return true; };

auto wire_vectors() -> bool {
    std::array<std::uint8_t,2> data{0,255};
    h::Packet packet{0x01020304,0x0506,127,1,"example.test:53",data};
    auto wire=hy2_test::datagram(packet);
    std::vector<std::uint8_t> expected{1,2,3,4,5,6,127,1,15,'e','x','a','m','p','l','e','.','t','e','s','t',':','5','3',0,255};
    if (!wire || *wire!=expected) return false;
    auto decoded=h::parse(*wire);
    if (!decoded || decoded->session!=packet.session || decoded->packet!=packet.packet || decoded->index!=127 ||
        decoded->count!=1 || decoded->address!=packet.address || !std::ranges::equal(decoded->payload,data)) return false;
    for (std::size_t size=0;size<wire->size()-data.size();++size)
        if (h::parse(std::span(*wire).first(size))) return false;
    for (auto count:{0u,2u}) {
        auto bad=*wire; bad[7]=static_cast<std::uint8_t>(count);
        if (h::parse(bad)) return false;
    }
    if (hy2_test::datagram({1,2,0,1,"",data}) || hy2_test::datagram({1,2,0,0,"x:1",data}) ||
        hy2_test::datagram({1,2,0,1,"x:1",std::vector<std::uint8_t>(65536)})) return false;
    std::vector<std::uint8_t> maximum(65535,123);
    auto empty = hy2_test::fragment(0,"x:1",{},12);
    if (empty.size() != 1 || empty.front().size() != 12) return false;
    auto single = hy2_test::fragment(0,"x:1",data,14);
    if (single.size() != 1 || single.front().size() != 14 ||
        !hy2_test::fragment(1,"x:1",data,12).empty() || !hy2_test::fragment(1,"x:1",maximum,13).empty()) return false;
    auto plan = hy2_test::fragment(1,"x:1",maximum,512);
    if (plan.size() != 132) return false;
    std::size_t total{};
    for (std::size_t i = 0; i < plan.size(); ++i) {
        auto part = h::parse(plan[i]);
        if (!part || plan[i].size() > 512 || part->index != i || part->count != plan.size() ||
            part->address != "x:1" || !std::ranges::equal(part->payload,
                std::span(maximum).subspan(total,part->payload.size()))) return false;
        total += part->payload.size();
    }
    return total == maximum.size();
}

auto session_generations() -> bool {
    h::Sessions sessions;
    unsigned admitted{};
    auto allow = [&](nx_quic_flow) { return admitted++ < 2; };
    auto a = sessions.acquire(0,1,true,allow);
    auto b = sessions.acquire(1,2,true,allow);
    if (!a || !b || sessions.acquire(2,2,true,allow) || sessions.expiry() != idle + 1) return false;
    auto refreshed = sessions.acquire(0,5,false,allow);
    if (!refreshed || !h::same(*refreshed,*a) || admitted != 3 || sessions.expiry() != idle + 2 ||
        sessions.acquire(0,4,true,allow) || sessions.acquire(1,idle + 2,true,admit)) return false;
    std::vector<nx_quic_flow> released;
    auto close = [&](nx_quic_flow flow) {
        if (!sessions.acquire(flow.id,idle + 2,false,admit)) released.push_back(flow);
    };
    sessions.expire(idle + 1,close);
    if (!released.empty()) return false;
    sessions.expire(idle + 2,close);
    if (released.size() != 1 || !h::same(released.front(),*b) || sessions.expiry() != idle + 5) return false;
    sessions.expire(idle + 5,close);
    if (released.size() != 2 || !h::same(released.back(),*a) || sessions.expiry()) return false;
    auto fresh = sessions.acquire(0,idle + 5,true,admit);
    if (!fresh || h::same(*fresh,*a) || sessions.acquire(0,idle + 6,false,admit,a->generation)) return false;
    sessions.release(*a);
    auto current = sessions.acquire(0,idle + 7,false,admit,fresh->generation);
    sessions.release(*fresh);
    return current && h::same(*fresh,*current) && !sessions.expiry();
}

auto session_churn() -> bool {
    h::Sessions sessions;
    std::array<nx_quic_flow,64> handles{};
    std::uint64_t now = 1;
    for (unsigned round = 0; round < 32; ++round) {
        for (std::uint32_t i = 0; i < handles.size(); ++i) {
            auto id = 0xffffffffu - i * 64;
            auto flow = sessions.acquire(id,now,true,admit);
            if (!flow || !flow->generation || h::same(*flow,handles[i])) return false;
            handles[i] = *flow;
        }
        for (std::size_t i = 0; i < handles.size(); ++i) {
            auto flow = handles[i];
            if (i % 2 == 0) sessions.release(flow);
            auto found = sessions.acquire(flow.id,now,false,admit);
            if (bool(found) != bool(i % 2) || (found && !h::same(*found,flow))) return false;
        }
        now += idle;
        unsigned retired{};
        sessions.expire(now,[&](nx_quic_flow) { ++retired; });
        if (retired != 32 || sessions.expiry()) return false;
    }
    return true;
}

auto shuffled_fragments() -> bool {
    h::Fragments assembly;
    std::vector<std::uint8_t> payload(65535);
    std::iota(payload.begin(),payload.end(),0);
    auto packets = hy2_test::fragment(7,"[2001:db8::1]:53",payload,600);
    if (packets.size() < 2) return false;
    std::mt19937 random(41);
    std::ranges::shuffle(packets,random);
    unsigned count{};
    auto deliver = [&](h::Bytes bytes) { count += std::ranges::equal(bytes,payload) ? 1 : 100; };
    for (auto const& wire : packets) {
        auto p = h::parse(wire);
        if (!p || count || p->session != 7 || p->address != "[2001:db8::1]:53") return false;
        assembly.feed({7,1},*p,1,true,deliver);
        if (!count) assembly.feed({7,1},*p,1,true,deliver);
    }
    if (count != 1 || assembly.expiry()) return false;
    std::array<std::uint8_t,1> a{'a'}, b{'b'};
    auto pair = [&](h::Bytes bytes) {
        count += std::ranges::equal(bytes,std::array<std::uint8_t,2>{'a','b'}) ? 1 : 100;
    };
    assembly.feed({7,1},{7,9,0,2,"x:1",a},2,true,pair);
    assembly.feed({8,2},{8,9,1,2,"y:2",b},2,true,pair);
    assembly.feed({7,3},{7,9,1,2,"x:1",b},2,true,pair);
    if (count != 1) return false;
    assembly.feed({7,1},{7,9,1,2,"x:1",b},2,true,pair);
    assembly.feed({8,2},{8,9,0,2,"y:2",a},2,true,pair);
    assembly.feed({7,3},{7,9,0,2,"x:1",a},2,true,pair);
    return count == 4 && !assembly.expiry();
}

auto bounded_failures() -> bool {
    std::array<std::uint8_t,1> a{1},b{2};
    h::Fragments assembly;
    unsigned delivered{};
    auto feed = [&](h::Packet p, std::uint64_t now = 1) {
        assembly.expire(now);
        assembly.feed({1,2},p,now,true,[&](h::Bytes bytes) {
            delivered += std::ranges::equal(bytes,std::array<std::uint8_t,2>{1,2}) ? 1 : 100;
        });
    };
    // Conflicting address, count, content and size all poison a partial.
    for (std::uint16_t id = 1; id <= 3; ++id) feed({1,id,0,2,"a:1",a});
    feed({1,1,1,2,"b:1",b});
    feed({1,2,1,3,"a:1",b});
    feed({1,3,0,2,"a:1",b});
    std::vector<std::uint8_t> max(65535);
    feed({1,4,0,2,"a:1",max});
    for (std::uint16_t id = 1; id <= 4; ++id) feed({1,id,1,2,"a:1",b});
    if (delivered || !h::Fragments::reserve(budget)) return false;
    h::Fragments::release(budget);
    feed({1,5,0,2,"a:1",a});
    feed({1,5,0,2,"a:1",a},life);
    feed({1,5,1,2,"a:1",b},life + 1);
    if (delivered || assembly.expiry() != life * 2 + 1) return false;
    feed({1,5,0,2,"a:1",a},life * 2);
    feed({1,5,1,2,"a:1",b},life * 2 + 1);
    if (delivered) return false;
    feed({1,5,0,2,"a:1",a},life * 2 + 1);
    return delivered == 1 && !assembly.expiry();
}

auto fragment_limits(bool inbound) -> bool {
    h::Fragments assembly;
    unsigned delivered{};
    std::vector<std::uint8_t> max(65535,42);
    auto consume = [&](h::Bytes bytes) { delivered += std::ranges::equal(bytes,max) ? 1 : 100; };
    for (unsigned round = 0; round < 2; ++round) {
        for (int i = 254; i > 0; --i) {
            h::Packet part{0,1,static_cast<std::uint8_t>(i),255,"x:1",{}};
            assembly.feed({0,1},part,1,inbound,consume);
            assembly.feed({0,1},part,1,inbound,consume);
        }
        assembly.feed({0,1},{0,1,0,255,"x:1",max},1,inbound,consume);
        if (delivered != round + 1 || assembly.expiry()) return false;
    }
    std::uint16_t limit = inbound ? 64 : 16;
    auto feed = [&](std::uint16_t id, std::uint8_t index) {
        std::array<std::uint8_t,1> byte{static_cast<std::uint8_t>(id)};
        assembly.feed({0,1},{0,id,index,2,"x:1",byte},1,inbound,[&](h::Bytes bytes) {
            delivered += bytes.size() == 2 && bytes[0] == id && bytes[1] == id ? 1 : 100;
        });
    };
    for (std::uint16_t id = 0; id <= limit; ++id) feed(id,0);
    feed(limit,1);
    if (delivered != 2) return false;
    for (std::uint16_t id = 0; id < limit; ++id) feed(id,1);
    if (delivered != 2u + limit || assembly.expiry()) return false;
    for (std::uint16_t id = 0; id < limit; ++id) feed(id,0);
    assembly.expire(1 + life);
    if (assembly.expiry() != 1 + 2 * life || !h::Fragments::reserve(budget)) return false;
    h::Fragments::release(budget);
    assembly.expire(1 + 2 * life);
    return !assembly.expiry();
}

auto shared_budget() -> bool {
    constexpr auto bytes = 10u << 20;
    std::atomic<unsigned> admitted{};
    std::barrier gate(9);
    std::array<std::thread,8> workers;
    for (auto& worker : workers) worker = std::thread([&] {
        bool acquired = h::Fragments::reserve(bytes);
        if (acquired) ++admitted;
        gate.arrive_and_wait();
        gate.arrive_and_wait();
        if (acquired) h::Fragments::release(bytes);
    });
    gate.arrive_and_wait();
    bool bounded = admitted == 3 && !h::Fragments::reserve(budget - 3 * bytes + 1);
    gate.arrive_and_wait();
    for (auto& worker : workers) worker.join();
    if (!bounded || !h::Fragments::reserve(budget)) return false;
    h::Fragments::release(budget);
    return true;
}

auto main() -> int {
    if (!wire_vectors()) return 1;
    if (!session_generations()) return 2;
    if (!shuffled_fragments()) return 3;
    if (!bounded_failures()) return 4;
    if (!fragment_limits(true) || !fragment_limits(false)) return 5;
    if (!shared_budget()) return 6;
    if (!session_churn()) return 7;
    std::println("Hy2 UDP vectors, bounded sessions/generations, shuffled fragments, duplicate/timeout/budget and empty datagrams passed");
}
