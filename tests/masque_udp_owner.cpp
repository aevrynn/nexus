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
import net.udp_socket;
#include "masque_fixture.hpp"

namespace m = plugin::masque;
using masque_fixture::Port;

using namespace std::chrono_literals;

auto receive(net::UdpSocket& socket, std::span<std::uint8_t> bytes) -> std::optional<net::UdpPacket> {
    for (unsigned attempt = 0; attempt < 100; ++attempt) {
        auto packet = socket.receive(bytes);
        if (!packet) return {};
        if (*packet) return *packet;
        std::this_thread::sleep_for(1ms);
    }
    return {};
}

auto main() -> int {
    auto& keys = masque_fixture::keys();
    for (auto path : {"/.well-known/masque/udp/", "/.well-known/masque/udp/a/0/",
        "/.well-known/masque/udp/a/65536/", "/.well-known/masque/udp/%2F/9/",
        "/.well-known/masque/udp/a../9/", "/.well-known/masque/udp/::1/9/",
        "/.well-known/masque/udp/a/9/?q"}) if (m::udp_target(keys, path)) return 1;
    auto v6 = m::udp_target(keys, "/.well-known/masque/udp/%3A%3A1/53/");
    if (!v6 || v6->family != 6 || v6->host[15] != 1 || v6->port != 53 ||
        m::udp_path(keys, *v6) != "/.well-known/masque/udp/%3A%3A1/53/") return 2;
    net::UdpSocket echo, upstream;
    net::UdpEndpoint local{4, {127,0,0,1}, 0};
    if (!echo.bind(local) || !upstream.bind(local)) return 3;
    auto endpoint = echo.local_endpoint();
    if (!endpoint) return 4;
    std::string path = std::format("/.well-known/masque/udp/localhost/{}/", endpoint->port);
    Port port(true);
    auto& owner = port.connection;
    if (port.request(path, "") || port.status != "403" || port.flow.generation || !port.destroy(4)) return 5;
    if (port.request(path) || !port.flow.generation || port.target.port != endpoint->port ||
        !port.status.empty() || port.target.family ||
        std::string_view(reinterpret_cast<char const*>(port.target.host), port.target.length) != "localhost") return 6;
    auto first = port.flow;
    nx_socket_address peer{.ip = {.family = 4, .bytes = {127, 0, 0, 1}}, .port = endpoint->port};
    auto mapped = peer;
    mapped.ip = {.family = 6, .bytes = {0,0,0,0,0,0,0,0,0,0,255,255,127,0,0,1}};
    if (owner.allow(first, mapped)) return 7;
    auto denied = peer;
    denied.ip.bytes[3] = 2;
    if (owner.allow(first, denied)) return 8;
    denied = peer;
    --denied.port;
    if (owner.allow(first, denied) || !owner.allow(first, peer)) return 9;
    if (owner.resolved(first, NX_QUIC_OK) || port.status != "200" || owner.allow(first, peer)) return 10;

    m::Storage payload{1, 2, 3};
    if (owner.datagram(4, m::Storage{0, 1, 2, 3}) || port.received.size() != 1 ||
        port.received.front() != payload || !upstream.send(*endpoint, port.received.front())) return 11;
    std::array<std::uint8_t, 32> input{};
    auto packet = receive(echo, input);
    if (!packet || !packet->valid || packet->size != payload.size() ||
        !std::ranges::equal(payload, std::span(input).first(packet->size))) return 12;
    if (!echo.send(packet->source, payload)) return 13;
    auto reply = receive(upstream, input);
    if (!reply || !reply->valid || reply->source != *endpoint || reply->size != payload.size() ||
        owner.send(first, std::span(input).first(reply->size)) ||
        port.datagrams != std::vector<m::Storage>{{0, 1, 2, 3}}) return 14;
    // The full listener loopback sends a reply from an unrelated socket
    // first and verifies the actual fixed-peer transport filters it.
    owner.close(first);
    if (port.closed != 1 || !port.destroy(8) || port.request(path) || owner.allow(first, peer) ||
        owner.resolved(first, NX_QUIC_OK) || !port.status.empty()) return 15;
    owner.stop();
    if (port.closed != 2 || owner.allow(port.flow, peer) || !port.destroy(12) || !port.request(path)) return 16;
    std::println("CONNECT-UDP auth, target policy, UDP echo and stop passed");
}
