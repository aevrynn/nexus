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

auto header_tests() -> int {
    auto fields = std::array{
        m::field(":method", "CONNECT"), m::field(":protocol", "connect-ip"),
        m::field(":scheme", "https"), m::field(":authority", "proxy.example:443"),
        m::field(":path", m::default_path), m::field("capsule-protocol", "?1"),
        m::field("proxy-authorization", "Bearer approved")
    };
    auto request = m::parse_headers(fields, false);
    if (!request || request->authority != "proxy.example:443" || request->protocol != "connect-ip" ||
        !request->capsule) return 1;
    Port server(true, true);
    if (server.request(m::default_path, "Bearer approved", "connect-udp") || server.status != "403") return 2;
    fields[5] = m::field(":method", "CONNECT");
    if (m::parse_headers(fields, false)) return 3;
    fields[5] = m::field("content-length", "0");
    if (m::parse_headers(fields, false)) return 4;
    fields[5] = m::field("capsule-protocol", "?1");
    fields[4] = m::field(":path", "relative");
    if (m::parse_headers(fields, false)) return 5;
    auto response = [](std::string_view status) {
        return m::parse_headers(std::array{m::field(":status", status)}, true);
    };
    auto ok = response("200");
    if (!ok || ok->status != 200) return 6;
    auto denied = response("403");
    if (!denied || denied->status != 403) return 7;
    if (response("204")) return 8;
    if (m::parse_headers(std::array{m::field(":status", "200"), m::field(":status", "200")}, true)) return 9;
    if (m::parse_headers(std::array{m::field(":status", "200"), m::field("content-type", "text/plain")}, true))
        return 10;
    return 0;
}

auto path_tests() -> int {
    auto& keys = masque_fixture::keys();
    auto parse = [&](std::string_view uri) { return m::ip_target(keys, uri); };
    auto any = parse(m::default_path);
    if (!any || any->prefix || any->protocol || !any->hostname.empty()) return 11;
    constexpr auto v4 = "/.well-known/masque/ip/192.0.2.0%2F24/17/";
    constexpr auto v6 = "/.well-known/masque/ip/2001%3Adb8%3A%3A%2F32/6/";
    constexpr auto dns = "/.well-known/masque/ip/Example.org./%31%37/";
    auto ipv4 = parse(v4);
    if (!ipv4 || !ipv4->prefix || ipv4->prefix->family != 4 || ipv4->prefix->bits != 24 ||
        ipv4->protocol != 17) return 12;
    auto ipv6 = parse(v6);
    if (!ipv6 || !ipv6->prefix || ipv6->prefix->family != 6 || ipv6->prefix->bits != 32 ||
        ipv6->prefix->ip[0] != 0x20 || ipv6->protocol != 6) return 13;
    auto host = parse(dns);
    if (!host || host->prefix || host->hostname != "Example.org." || host->protocol != 17 ||
        m::ip_scope(keys, dns)) return 14;
    auto zero = parse("/.well-known/masque/ip/0.0.0.0%2F0/0/");
    if (!zero || !zero->prefix || zero->prefix->bits != 0 || zero->protocol != 0) return 15;
    for (std::string_view path : std::array<std::string_view, 3>{m::default_path, v4, v6}) {
        Port client(false, true);
        auto scope = m::ip_scope(keys, path);
        if (!scope) return 16;
        client.config.path = path;
        client.config.scope = *scope;
        if (!client.open_ip() || client.path != path || parse(client.path) != parse(path)) return 17;
    }
    std::array bad_targets{
        "/.well-known/masque/ip//*/", "/.well-known/masque/ip/192.0.2.1%2F24/*/", "/.well-known/masque/ip/192.0.2.0%2F33/*/",
        "/.well-known/masque/ip/2001:db8::1/*/", "/.well-known/masque/ip/2001%3Adb8%3A%3A1%2F64/*/",
        "/.well-known/masque/ip/fe80%3A%3A1%25eth0/*/", "/.well-known/masque/ip/01.02.03.04/*/",
        "/.well-known/masque/ip/example.com%2Fevil/*/", "/.well-known/masque/ip/example.com%00/*/", "/.well-known/masque/ip/%2F24/*/",
        "/.well-known/masque/ip/example..org/*/", "/.well-known/masque/ip/example.com%252Ffoo/*/"};
    for(auto text:bad_targets)if(parse(text))return 18;
    std::array bad_paths{"/.well-known/masque/ip/", "/.well-known/masque/ip/*/*", "/.well-known/masque/ip/*/*/extra/", "/.well-known/masque/ip/*/*/?x=1"};
    for(auto text:bad_paths)if(parse(text))return 19;
    std::array bad_protocols{"/.well-known/masque/ip/*//", "/.well-known/masque/ip/*/256/", "/.well-known/masque/ip/*/-1/", "/.well-known/masque/ip/*/0000/", "/.well-known/masque/ip/*/%2F/"};
    for(auto text:bad_protocols)if(parse(text))return 20;
    for(auto proto:{"0","255","000","%2A"})if(!parse(std::string("/.well-known/masque/ip/*/")+proto+"/"))return 21;
    if (m::ip_scope(keys, "/.well-known/masque/ip/*/0/") ||
        m::ip_scope(keys, "/.well-known/masque/ip/*/43/")) return 22;
    if (parse("/.well-known/masque/ip/name%2Fescape/*/")) return 23;
    return 0;
}
auto main() -> int {
    if (auto result = header_tests()) return result;
    if (auto result = path_tests()) return result;
    std::println("CONNECT-IP request, response and default URI scope passed");
}
