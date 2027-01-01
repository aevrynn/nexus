#include "../include/nexus/protocol_quic_tunnel.h"
import std;
import platform.ip_address;
import plugin.masque.address;
import plugin.masque.capsule;
import plugin.masque.packet;
import plugin.masque.headers;
import plugin.masque.control;
import plugin.masque.config;
import plugin.masque.connection;
#include "masque_fixture.hpp"

namespace m = plugin::masque;
using masque_fixture::Port;


auto checksum(std::span<std::uint8_t> packet) -> void {
    auto length=std::size_t(packet[0]&15)*4;packet[10]=packet[11]=0;
    std::uint32_t sum=0;for(std::size_t i=0;i<length;i+=2)sum+=(std::uint32_t(packet[i])<<8)|packet[i+1];
    while(sum>>16)sum=(sum&0xffff)+(sum>>16);auto value=static_cast<std::uint16_t>(~sum);
    packet[10]=value>>8;packet[11]=value;
}
auto ipv4(std::uint8_t proto=17,bool options=false) -> std::vector<std::uint8_t> {
    std::vector<std::uint8_t> packet(options ? 24 : 20);packet[0]=options ? 0x46 : 0x45;packet[3]=packet.size();
    packet[8]=64;packet[9]=proto;packet[12]=192;packet[14]=2;packet[15]=11;
    packet[16]=198;packet[17]=51;packet[18]=100;packet[19]=42;
    if(options) {packet[20]=131;packet[21]=4;packet[22]=4;}
    checksum(packet);return packet;
}
auto ipv6() -> std::array<std::uint8_t,64> {
    std::array<std::uint8_t,64> packet{};packet[0]=0x60;packet[5]=24;packet[6]=0;packet[7]=64;
    packet[8]=0x20;packet[9]=1;packet[10]=0x0d;packet[11]=0xb8;packet[23]=11;
    packet[24]=0x20;packet[25]=1;packet[26]=0x0d;packet[27]=0xb8;packet[29]=1;packet[39]=42;
    packet[40]=60;packet[48]=17;return packet;
}
auto check_ipv4() -> int {
    m::Prefix source{4,24,{192,0,2,0}};
    m::Range route{4,17,{198,51,100,0},{198,51,100,255}};
    auto packet = ipv4();
    auto view = m::inspect(packet);
    if (!view || view->family != 4 || view->protocol != 17 || view->hops != 64 ||
        !source.includes(view->source) || !route.matches(4, 17, view->destination)) return 1;
    auto outside = packet;
    outside[14] = 3;
    checksum(outside);
    auto other = m::inspect(outside);
    if (!other || source.includes(other->source)) return 2;
    outside = packet;
    outside[18] = 101;
    checksum(outside);
    other = m::inspect(outside);
    if (!other || route.matches(other->family, other->protocol, other->destination)) return 3;
    auto tcp = m::inspect(ipv4(6));
    if (!tcp || route.matches(tcp->family, tcp->protocol, tcp->destination)) return 4;
    auto icmp = m::inspect(ipv4(1));
    if (!icmp || !route.matches(icmp->family, icmp->protocol, icmp->destination)) return 5;
    m::Scope scope{m::range({4,24,{198,51,100,0}}), 17};
    if (!scope.matches(4, 17, view->destination) || scope.matches(4, 17, view->source) ||
        scope.matches(4, 6, tcp->destination) || !scope.matches(4, 1, icmp->destination)) return 28;
    auto later = ipv4();
    later[7] = 1;
    checksum(later);
    auto fragment = m::inspect(later);
    if (!fragment || !fragment->noninitial || !fragment->fragmented) return 32;
    if (m::inspect(ipv4(17, true))) return 6;
    packet[8] ^= 1;
    if (m::inspect(packet)) return 7;
    packet = ipv4();
    packet.push_back(0);
    if (m::inspect(packet)) return 8;
    auto malformed = ipv4(17, true);
    malformed[21] = 1;
    checksum(malformed);
    if (m::inspect(malformed)) return 9;
    m::Address rejected{1,{4,32,{}}};
    if (!rejected.rejection() || m::usable(4, rejected.prefix.ip)) return 10;
    return 0;
}

auto check_ipv6() -> int {
    auto packet = ipv6();
    m::Prefix source{6,32,{0x20,1,0x0d,0xb8}};
    m::Range route{6,17,{0x20,1,0x0d,0xb8,0,1},{0x20,1,0x0d,0xb8,0,1,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff}};
    auto view = m::inspect(packet);
    if (!view || view->family != 6 || view->protocol != 17 || !source.includes(view->source) ||
        !route.matches(6, 17, view->destination)) return 11;
    packet[48] = 58;
    view = m::inspect(packet);
    if (!view || !route.matches(view->family, view->protocol, view->destination)) return 12;
    packet = ipv6();
    packet[40] = 43;
    packet[48] = 17;
    packet[51] = 1;
    if (m::inspect(packet)) return 13;
    packet[51] = 0;
    if (!m::inspect(packet)) return 14;
    packet = ipv6();
    packet[6] = 44;
    packet[40] = 17;
    packet[43] = 8;
    view = m::inspect(packet);
    if (!view || !view->fragmented || !view->noninitial || view->protocol != 17) return 15;
    Port server(true, true);
    server.config.pool.add(source, {}, {}, true);
    server.config.routes.push_back(route);
    if (server.request(m::default_path, "Bearer approved", "connect-ip") || server.status != "200") return 29;
    for (auto protocol : {17, 58}) {
        packet[40] = static_cast<std::uint8_t>(protocol);
        m::Storage fragment{0};
        fragment.append_range(packet);
        if (server.connection.datagram(0, fragment) || !server.received.empty()) return 30;
    }
    packet[40] = 60;
    if (m::inspect(packet)) return 16;
    packet[42] = packet[43] = 0;
    packet[48] = 17;
    view = m::inspect(packet);
    if (!view || !view->fragmented || view->noninitial || view->protocol != 17) return 17;
    packet = ipv6();
    packet[41] = 8;
    if (m::inspect(packet)) return 18;
    packet = ipv6();
    packet[40] = 0;
    if (m::inspect(packet)) return 19;
    packet = ipv6();
    packet[6] = 253;
    if (m::inspect(packet)) return 20;
    packet[6] = 50;
    view = m::inspect(packet);
    if (!view || view->protocol != 50) return 21;
    std::array<std::uint8_t,80> mobile{};
    auto base = ipv6();
    std::copy_n(base.begin(),48,mobile.begin());
    mobile[5] = 40;
    mobile[48] = 17;
    mobile[49] = 2;
    mobile[50] = 0xc9;
    mobile[51] = 16;
    if (m::inspect(mobile)) return 26;
    mobile[51] = 23;
    if (m::inspect(mobile)) return 27;
    return 0;
}

auto check_receiver_policy() -> int {
    Port server(true, true);
    server.config.pool.add({4,24,{192,0,2,0}}, {}, {}, true);
    server.config.routes.push_back({4,17,{198,51,100,0},{198,51,100,255}});
    if (server.request("/.well-known/masque/ip/198.51.100.0%2F24/17/", "Bearer approved", "connect-ip") ||
        server.status != "200") return 22;
    auto deliver = [&](m::Bytes input) {
        m::Storage datagram{0};
        datagram.append_range(input);
        return !server.connection.datagram(0, datagram);
    };
    auto pkt = ipv4();
    if (!deliver(pkt) || server.received.size() != 1 || server.received.front() != pkt) return 23;
    pkt[14] = 3;
    checksum(pkt);
    if (!deliver(pkt) || !deliver(ipv4(6)) || server.received.size() != 1) return 24;
    pkt[8] ^= 1;
    if (!deliver(pkt) || server.received.size() != 1) return 25;
    pkt = ipv4();
    pkt[7] = 1;
    checksum(pkt);
    if (!deliver(pkt) || server.received.size() != 1) return 31;
    if (server.connection.withdraw() || !server.withdrawn || !deliver(ipv4()) ||
        server.received.size() != 1 || server.records.back() != m::Storage{1,0,3,0}) return 33;

    Port client(false, true);
    client.config.local.push_back({4,32,{192,0,2,11}});
    client.config.routes.push_back({4,17,{198,51,100,0},{198,51,100,255}});
    if (!client.open_ip()) return 34;
    auto valid = ipv4(), invalid = ipv4(6);
    std::array packets{nx_ip_packet{valid.data(), valid.size(), 4}, nx_ip_packet{invalid.data(), invalid.size(), 4}};
    auto& connection = client.connection;
    if (connection.send_ip(0, client.generation + 1, client.revision, packets) ||
        connection.send_ip(0, client.generation, client.revision + 1, packets)) return 35;
    client.block = true;
    if (connection.send_ip(0, client.generation, client.revision, packets) || !client.datagrams.empty()) return 36;
    client.block = false;
    if (connection.send_ip(0, client.generation, client.revision, packets) != 1 || client.datagrams.size() != 1 ||
        connection.send_ip(0, client.generation, client.revision, std::span(packets).last(1)) != NX_QUIC_DENIED)
        return 37;
    if (connection.withdraw() || !client.withdrawn || connection.send_ip(0, client.generation, client.revision, packets))
        return 38;
    return 0;
}

auto check_too_big() -> int {
    Port client(false, true);
    client.config.system = true;
    client.config.local.push_back({4,32,{198,51,100,42}});
    client.config.routes.push_back({4,0,{192,0,2,0},{192,0,2,255}});
    if (!client.open_ip()) return 40;
    if (client.connection.data(client.stream, m::Storage{3,10,4,192,0,2,0,192,0,2,255,0}, false))
        return 41;
    auto packet = ipv4();
    packet.resize(1400);
    packet[2] = 1400 >> 8;
    packet[3] = 1400 & 255;
    packet[6] = 0x40;
    checksum(packet);
    m::Storage wire{0};
    wire.append_range(packet);
    client.block = true;
    if (client.connection.datagram(0, wire) || !client.datagrams.empty() || !client.received.empty()) return 42;
    client.block = false;
    if (client.connection.stream_event(client.stream, NX_QUIC_STREAM_WRITABLE) || client.datagrams.size() != 1)
        return 43;
    auto data = m::Bytes(client.datagrams.front()).subspan(1);
    auto reply = m::inspect(data);
    if (!reply || reply->protocol != 1 || reply->destination[3] != 11 || data.size() != 576 ||
        data[20] != 3 || data[21] != 4 || m::word(data, 26) != 1280 || m::checksum(data.subspan(20))) return 44;
    if (client.connection.datagram(0, wire) || client.datagrams.size() != 1) return 45;
    return 0;
}

auto main() -> int {
    if (auto result = check_ipv4()) return result;
    if (auto result = check_ipv6()) return result;
    if (auto result = check_receiver_policy()) return result;
    if (auto result = check_too_big()) return result;
    std::println("CONNECT-IP packet framing, advertised policy, revocation and MTU reporting passed");
}
