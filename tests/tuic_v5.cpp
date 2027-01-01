#include "../include/nexus/protocol_quic_profile.h"
#include <cstring>
import std;
import crypto;
import tls.schedule;
import config;
import platform.os_fs;
import relay.quic_application_profile;
import plugin.tuic.profile;
import plugin.tuic.wire;
#include "support/stream_credentials.hpp"
#include "support/tuic_port.hpp"

namespace t = tuic_plugin;
namespace test = tuic_test;

namespace {
    auto check_fragments(test::Port& self,nx_destination const& addr) -> bool {
        std::array<std::uint8_t,t::max_connect> address{};
        auto header = 10 + t::write_target(address.data(),addr);
        for (auto size : {0u,1u,2048u,2049u,65535u}) {
            std::vector<std::uint8_t> payload(size);
            std::iota(payload.begin(),payload.end(),std::uint8_t{0});
            auto expected = std::max(1u,(size + 2047) / 2048);
            for (bool stream : {false,true}) {
                self.packets.clear();
                if (t::transmit(self.port,addr,7,9,payload,stream,header + 2048,false) ||
                    self.packets.size() != expected) return false;
                unsigned i{};
                for (auto const& wire : self.packets) {
                    if (wire[0] != 5 || wire[1] != 2 || wire.size() > header + 2048) return false;
                    auto p = t::decode_packet(wire);
                    if (!p || p->count != expected || p->index != i || p->association != 7 || p->id != 9 ||
                        !test::same(p->target,addr)) return false;
                    auto remaining = std::span(payload).subspan(i++ * 2048u);
                    if (!std::ranges::equal(p->payload,remaining.first(std::min<std::size_t>(remaining.size(),2048)))) return false;
                    auto short_packet = std::span(wire).first(wire.size()-1);
                    if (t::decode_packet(short_packet)) return false;
                }
            }
        }
        self.packets.clear();
        std::array<std::uint8_t,65> data{};
        auto transmit = [&](auto mtu) { return t::transmit(self.port,addr,0,0,data,false,mtu,false); };
        if (transmit(header) != NX_QUIC_ERROR || transmit(header + 1) != NX_QUIC_ERROR || !self.packets.empty()) return false;
        self.available.datagrams = 32;
        if (transmit(header + 2) != NX_QUIC_BLOCKED || !self.packets.empty()) return false;
        self.available.datagrams = 128;
        self.reject_output = true;
        if (transmit(header + 2) != NX_QUIC_ERROR || !self.packets.empty()) return false;
        self.reject_output = false;
        return true;
    }

    auto check_defrag(test::Port& self,nx_destination const& dom) -> int {
        std::vector<std::uint8_t> udp(1400);
        for (std::size_t i = 0; i < udp.size(); ++i) udp[i] = static_cast<std::uint8_t>(i ^ 0x5a);
        self.packets.clear();
        if (t::transmit(self.port,dom,7,42,udp,false,500,false) || self.packets.size() < 3) return 10;
        static_assert(sizeof(t::Fragments) < 128);
        t::Fragments defrag;
        unsigned received{};
        auto deliver = [&](nx_destination const& dst,t::Bytes bytes) {
            received += test::same(dom,dst) && std::ranges::equal(bytes,udp) ? 1 : 100;
            return true;
        };
        for (auto const& wire : self.packets | std::views::reverse) {
            auto p = t::decode_packet(wire);
            if (!p || received) return 11;
            defrag.feed(*p,1,deliver);
        }
        if (received != 1 || defrag.pending()) return 16;
        auto p0 = t::decode_packet(self.packets[0]);
        if (!p0) return 17;
        defrag.feed(*p0,2,deliver);
        defrag.feed(*p0,3,deliver);
        if (received != 1 || defrag.pending() != 1) return 19;
        defrag.expire(3,7);
        if (defrag.pending()) return 20;

        std::array<std::uint8_t,2> tail{3,4},middle{1,2};
        nx_destination unknown{.network=NX_UDP,.family=255};
        unsigned completed{};
        bool blocked = true;
        auto feed = [&](t::Packet p,std::uint64_t now) {
            defrag.feed(p,now,[&](nx_destination const& target,t::Bytes bytes) {
                if (blocked) return false;
                completed += test::same(target,dom) &&
                    std::ranges::equal(bytes,std::array<std::uint8_t,4>{1,2,3,4}) ? 1 : 100;
                return true;
            });
        };
        feed({7,43,3,2,unknown,tail},4);
        feed({7,43,3,0,dom,{}},4);
        feed({7,43,3,1,unknown,middle},4);
        if (completed || defrag.pending() != 1) return 21;
        blocked = false;
        feed({7,43,3,1,unknown,middle},4);
        if (completed != 1 || defrag.pending()) return 22;

        constexpr std::uint64_t ttl = 5'000'000'000;
        feed({7,44,3,0,dom,middle},10);
        feed({8,44,2,1,unknown,tail},20);
        feed({7,44,3,1,unknown,middle},30);
        if (defrag.expiry() != 10 + ttl) return 23;
        defrag.expire(10 + ttl - 1);
        if (defrag.pending() != 2) return 24;
        defrag.expire(10 + ttl);
        if (defrag.pending() != 1 || defrag.expiry() != 20 + ttl) return 25;
        feed({8,44,2,0,dom,middle},11 + ttl);
        if (completed != 2 || defrag.pending() || defrag.expiry()) return 26;
        feed({9,44,2,0,dom,middle},12 + ttl);
        feed({9,45,1,0,dom,std::array<std::uint8_t,4>{1,2,3,4}},12 + ttl * 2);
        if (completed != 3 || defrag.pending() || defrag.expiry()) return 27;
        for (std::uint16_t id = 0; id < 64; ++id) feed({id,50,2,1,unknown,tail},100 + id);
        feed({1000,50,2,1,unknown,tail},200);
        if (defrag.pending() != 64 || defrag.expiry() != 101 + ttl) return 29;
        defrag.expire(0,1);
        if (defrag.pending() != 63 || defrag.expiry() != 102 + ttl) return 31;
        defrag.expire(200 + ttl);
        if (defrag.pending() || defrag.expiry()) return 32;
        for (std::uint16_t i = 0; i < 8; ++i)
            feed({static_cast<std::uint16_t>(i % 3),i,2,1,unknown,tail},500 + i);
        defrag.expire(0,0);
        if (defrag.pending() != 5 || defrag.expiry() != 501 + ttl) return 34;
        defrag.expire(504 + ttl);
        if (defrag.pending() != 2 || defrag.expiry() != 505 + ttl) return 35;
        feed({2,5,2,0,dom,middle},504 + ttl);
        if (completed != 4 || defrag.pending() != 1 || defrag.expiry() != 507 + ttl) return 36;
        defrag.expire(UINT64_MAX);
        return defrag.expiry() || defrag.pending() ? 37 : 0;
    }
}

auto main() -> int {
    stream_test::Credential id("550e8400-e29b-41d4-a716-446655440000"), pass("tuic-secret"), wrong("other-secret");
    auto inbound = test::profile(true,id.path.generic_string(),pass.path.generic_string());
    auto outbound = test::profile(false,id.path.generic_string(),pass.path.generic_string());
    auto bad = test::profile(true,id.path.generic_string(),wrong.path.generic_string());
    std::array<std::uint8_t,32> master{},transcript{};
    std::iota(master.begin(),master.end(),0x10);
    std::iota(transcript.begin(),transcript.end(),0x80);
    auto secret = tls::exporter_master_secret(crypto::Hash::sha256,master,transcript);
    if (!secret) return 1;
    test::Port client(*outbound,secret->view()), server(*inbound,secret->view()), invalid(*bad,secret->view());
    if (client.signal() || server.signal() || invalid.signal() || client.writes.size() != 1) return 2;
    auto const& auth = client.writes.front();
    constexpr std::array<std::uint8_t,16> uuid{0x55,0x0e,0x84,0x00,0xe2,0x9b,0x41,0xd4,
                                             0xa7,0x16,0x44,0x66,0x55,0x44,0x00,0x00};
    if (auth.size() != t::auth_size || auth[0] != 5 || auth[1] ||
        !std::ranges::equal(std::span(auth).subspan(2,16),uuid) || server.command(auth) ||
        server.user != "u1" || server.published != 1 || invalid.command(auth) != NX_QUIC_ERROR) return 3;
    if (invalid.command(std::span(auth).first(49)) != NX_QUIC_ERROR) return 4;
    auto dom = test::domain("example.com",443);
    auto v4 = test::target(4,std::array<std::uint8_t,4>{127,0,0,1},8443);
    auto v6 = test::target(6,std::array<std::uint8_t,16>{0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1},53);
    auto longest = test::domain(std::string(255,'a'),65535);
    nx_quic_flow flow{};
    for (auto addr : {dom,v4,v6,longest}) {
        if (!check_fragments(client,addr)) return 30;
        addr.network = NX_TCP;
        if (client.open(addr,flow)) return 5;
        auto const& wire = client.writes.back();
        if (wire[0] != 5 || wire[1] != 1 || (addr.length == 255 && wire.size() != t::max_connect)) return 5;
        auto body = t::Bytes(wire).subspan(2);
        auto parsed = t::read_target(body,NX_TCP);
        if (!parsed || parsed->size != body.size() || !test::same(parsed->destination,addr)) return 6;
        for (std::size_t size = 0; size < body.size(); ++size)
            if (t::read_target(body.first(size),NX_TCP).error() != t::DecodeError::incomplete) return 6;
    }
    if (client.open({.network=NX_TCP},flow) != NX_QUIC_ERROR ||
        t::read_target(std::array<std::uint8_t,1>{255},NX_TCP)) return 7;
    if (client.open({.network=NX_UDP},flow) || client.send(flow,v4,{}) ||
        server.datagram(client.packets.back()) || server.routed.size() != 1) return 8;
    client.tunnel.close_udp(client.connection,flow);
    if (client.writes.back() != test::Data{5,3,0,1} || server.command(client.writes.back()) ||
        server.closed.size() != 1 || server.closed[0].id != flow.id) return 8;
    if (server.datagram(test::Data{5,4}) || server.datagram(test::Data{5,4,0}) != NX_QUIC_ERROR) return 9;
    if (auto error = check_defrag(client,dom)) return error;
    std::println("TUIC v5 TLS exporter token, commands, address encoding and UDP defragmentation passed");
}
