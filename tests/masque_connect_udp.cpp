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

auto main() -> int {
    constexpr std::string_view path = "/.well-known/masque/udp/a/53/";
    std::vector request{
        m::field(":method", "CONNECT"), m::field(":protocol", "connect-udp"),
        m::field(":scheme", "https"), m::field(":authority", "proxy.example"),
        m::field(":path", path), m::field("proxy-authorization", "bEaReR approved")
    };
    Port port(true);
    auto parsed = m::parse_headers(request, false);
    if (!parsed || parsed->authority != "proxy.example" || parsed->path != path ||
        !port.config.authenticate(*parsed)) return 1;
    request.push_back(m::field("content-length", "0"));
    if (m::parse_headers(request, false)) return 2;
    request.back() = m::field(":path", "/other");
    if (m::parse_headers(request, false)) return 3;
    request.back() = m::field("proxy-authorization", "Bearer approved");
    if (m::parse_headers(request, false)) return 4;
    if (port.request(path, "Bearer approved", "websocket") || port.status != "403" || !port.destroy(4)) return 5;
    for (auto [status, accepted] : std::array<std::pair<std::string_view, bool>, 7>{{
        {"200", true}, {"299", true}, {"204", false}, {"205", false}, {"206", false},
        {"403", false}, {"20a", false}}}) {
        auto fields = std::array{m::field(":status", status)};
        auto response = m::parse_headers(fields, true);
        if (bool(response && response->status >= 200 && response->status < 300) != accepted) return 6;
    }
    auto invalid = std::array{m::field(":status", "200"), m::field("content-type", "x")};
    if (m::parse_headers(invalid, true)) return 7;
    if (port.request(path, "Bearer rejected") || port.status != "403" || !port.destroy(8)) return 8;
    if (port.request(path, "Bearer approved", "connect-udp", NX_QUIC_HTTP | NX_QUIC_EARLY) ||
        port.status != "403" || !port.destroy(12)) return 9;
    if (port.request(path, "bEaReR approved") || !port.flow.generation || !port.status.empty()) return 10;
    if (m::valid_token("bad=token") || m::valid_token("=bad") || m::valid_token("") ||
        !m::valid_token("a-._~+/==")) return 11;
    std::println("CONNECT-UDP request, authentication and response policy passed");
}
