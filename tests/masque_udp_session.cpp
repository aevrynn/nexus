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
import quic.varint;
#include "masque_fixture.hpp"

namespace m = plugin::masque;
using masque_fixture::Port;

namespace q = quic;
static_assert(sizeof(m::Reader) < 1024, "Split capsule bodies must be allocated lazily");

auto colliding_streams() -> bool {
    Port port(true);
    auto& app = port.connection;
    constexpr auto path = "/.well-known/masque/udp/localhost/53/";
    struct Active {
        nx_quic_stream handle{};
        nx_quic_flow flow{};
    };
    auto start = [&](Active& item, std::int64_t id) {
        port.stream = {id, nullptr};
        if (port.request(path) || !port.stream.state || !port.flow.generation) return false;
        item = {port.stream, port.flow};
        return !app.resolved(item.flow, NX_QUIC_OK) && port.status == "200";
    };
    auto deliver = [&](Active const& item, m::Bytes wire) {
        auto before = port.received.size();
        return !app.datagram(item.handle.id, wire) && port.received.size() == before + 1 &&
            port.delivered.id == item.flow.id && port.delivered.generation == item.flow.generation &&
            port.received.back() == m::Storage{42};
    };
    auto release = [&](Active& item) {
        return !app.stream_event(item.handle, NX_QUIC_STREAM_DESTROY) && !item.handle.state;
    };
    Active a, b, c, replacement;
    // All three IDs map to the same preferred slot.
    if (!start(a, 0) || !start(b, 64) || !start(c, 128)) return false;
    if (!deliver(c, m::Storage{0,42}) || !deliver(a, m::Storage{0x40,0,42}) ||
        !deliver(b, m::Storage{0xc0,0,0,0,0,0,0,0,42})) return false;
    if (!release(b) || !release(a) || !start(replacement, 192) || port.closed != 2) return false;
    auto before = port.received.size();
    if (app.datagram(0, m::Storage{0,42}) || app.datagram(64, m::Storage{0,42}) ||
        app.datagram(128, m::Storage{0x40,1,42}) || port.received.size() != before ||
        app.send(a.flow, m::Storage{1}) != NX_QUIC_ERROR || app.resolved(b.flow, NX_QUIC_OK)) return false;
    port.stream = {128, nullptr};
    if (port.request(path) != NX_QUIC_ERROR || port.stream.state) return false;
    if (!deliver(replacement, m::Storage{0,42}) || !deliver(c, m::Storage{0,42})) return false;
    if (app.datagram(128, m::Storage{0x40}) || port.resets != 1 || !deliver(replacement, m::Storage{0,42}))
        return false;
    return release(c) && release(replacement) && port.closed == 4;
}

auto split_around_mtu() -> bool {
    m::Reader reader;
    for (auto length : {1500u, 1501u, 17u, 1499u, 0u}) {
        m::Storage payload(length, static_cast<std::uint8_t>(length));
        m::Storage wire{0};
        if (!q::append_varint(wire, length + 1)) return false;
        wire.push_back(0);
        wire.append_range(payload);
        unsigned delivered = 0;
        auto emit = [&](m::Capsule kind, m::Bytes data) {
            ++delivered;
            return kind == m::Capsule::datagram && std::ranges::equal(data, payload);
        };
        for (auto& byte : wire)
            if (!reader.feed({&byte, 1}, false, m::max_udp_payload, emit)) return false;
        if (!reader.complete() || delivered != 1) return false;
    }
    return true;
}

auto main() -> int {
    if (!colliding_streams()) return 17;
    if (!split_around_mtu()) return 18;
    Port port(true);
    auto& requests = port.connection;
    constexpr auto uri = "/.well-known/masque/udp/localhost/53/";
    std::array<std::uint8_t, 3> data{0, 4, 7};
    if (port.request(uri) || !port.flow.generation || requests.send(port.flow, data) != NX_QUIC_ERROR ||
        requests.datagram(0, data) || !port.received.empty()) return 1;
    auto first = port.flow;
    if (requests.stream_event(port.stream, NX_QUIC_STREAM_RESET) || port.closed != 1 || !port.destroy(4)) return 2;
    if (port.request(uri) || port.flow.generation == first.generation || requests.resolved(first, NX_QUIC_OK) ||
        !port.status.empty() || requests.resolved(port.flow, NX_QUIC_OK) || port.status != "200") return 3;
    auto next = port.flow;
    port.block = true;
    if (requests.send(next, data) != NX_QUIC_BLOCKED || !port.datagrams.empty()) return 4;
    port.block = false;
    if (requests.send(next, data) || port.datagrams != std::vector<m::Storage>{{0, 0, 4, 7}}) return 5;
    if (requests.stream_event(port.stream, NX_QUIC_STREAM_STOP) || requests.send(next, data) != NX_QUIC_ERROR ||
        requests.datagram(4, data) || port.received != std::vector<m::Storage>{{4, 7}}) return 6;
    if (requests.stream_event(port.stream, NX_QUIC_STREAM_RESET) || requests.datagram(4, data) ||
        port.received.size() != 1 || port.closed != 2 || !port.destroy(8)) return 7;
    if (port.request(uri) || port.flow.generation == next.generation || requests.send(next, data) != NX_QUIC_ERROR)
        return 8;

    std::vector<std::uint8_t> wire{0,4,0,1,2,3, 0x21,2,8,9, 0,2,2,42, 0,1,0};
    for (std::size_t chunk = 1; chunk <= wire.size(); ++chunk) {
        m::Reader parser;
        std::vector<m::Storage> received;
        auto emit = [&](m::Capsule kind, m::Bytes bytes) {
            received.emplace_back(bytes.begin(), bytes.end());
            return kind == m::Capsule::datagram;
        };
        for (std::size_t off = 0; off < wire.size(); off += chunk) {
            auto part = std::span(wire).subspan(off, std::min(chunk, wire.size() - off));
            if (!parser.feed(part, false, 16, emit)) return 9;
        }
        if (!parser.complete() || received != std::vector<m::Storage>{{1, 2, 3}, {}}) return 10;
    }
    auto ignore = [](m::Capsule, m::Bytes) { return true; };
    {
        m::Reader parser;
        auto error = parser.feed(std::array<std::uint8_t, 2>{0,0}, false, 8, ignore);
        if (error || error.error() != m::DecodeError::malformed) return 11;
    }
    {
        m::Reader parser;
        if (!parser.feed(std::array<std::uint8_t, 3>{0,2,0}, false, 8, ignore) || parser.complete()) return 12;
    }
    {
        m::Storage oversized{0};
        q::append_varint(oversized, 65529);
        oversized.push_back(0);
        m::Reader parser;
        auto error = parser.feed(oversized, false, 8, ignore);
        if (error || error.error() != m::DecodeError::too_large) return 13;
        oversized.back() = 2;
        m::Reader unknown;
        if (!unknown.feed(oversized, false, 8, ignore) || unknown.complete()) return 14;
    }
    for (bool control : {false, true}) {
        m::Reader parser;
        m::Storage bytes(control ? 5000 : 9000);
        for (std::size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<std::uint8_t>(i * 13 + 5);
        m::Storage input{0x29};
        q::append_varint(input, 64);
        input.insert(input.end(), 64, 0xaa);
        input.push_back(control ? 1 : 0);
        q::append_varint(input, bytes.size() + !control);
        if (!control) input.push_back(0);
        input.append_range(bytes);
        auto chunk = control ? 512u : 333u;
        unsigned count = 0;
        for (std::size_t off = 0; off < input.size(); off += chunk) {
            auto part = std::span(input).subspan(off, std::min<std::size_t>(chunk, input.size() - off));
            if (!parser.feed(part, control, m::max_udp_payload, [&](m::Capsule kind, m::Bytes body) {
                ++count;
                return kind == (control ? m::Capsule::assign : m::Capsule::datagram) && std::ranges::equal(body, bytes);
            })) return 15;
        }
        if (count != 1 || !parser.complete()) return 16;
    }
    std::println("CONNECT-UDP authorization, generations, backpressure and split capsules passed");
}
