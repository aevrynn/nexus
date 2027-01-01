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
import quic.h3_datagram;
import quic.varint;
#include "masque_fixture.hpp"

namespace m = plugin::masque;
using masque_fixture::Port;

namespace q=quic;

auto test_datagrams() -> int {
    std::array<std::uint8_t,20> bytes{};
    for(auto stream:std::array<std::uint64_t,7>{0,4,252,256,65532,65536,q::max_varint-3}) {
        auto length=q::write_http3_datagram_prefix(bytes,stream);
        if(!length)return 1;
        bytes[*length]=0;bytes[*length+1]=0xaa;
        auto parsed=q::parse_http3_datagram(std::span(bytes).first(*length+2));
        if(!parsed || parsed->stream_id!=stream || parsed->payload.size()!=2)return 2;
        auto proxy=q::parse_proxy_datagram(parsed->payload,true);
        if(!proxy || proxy->context_id || proxy->payload.size()!=1 || proxy->payload[0]!=0xaa)return 3;
        for(std::size_t n=0;n<*length;++n)if(q::parse_http3_datagram(std::span(bytes).first(n)))return 4;
    }
    if(q::write_http3_datagram_prefix(bytes,1) || q::write_http3_datagram_prefix(bytes,q::max_varint) ||
       q::write_http3_datagram_prefix(std::span(bytes).first(0),0))return 5;
    std::array<std::uint8_t,8> oversized{};q::write_varint(oversized,q::max_quarter_stream_id+1);
    auto invalid=q::parse_http3_datagram(oversized);
    if(invalid || invalid.error()!=q::DatagramError::malformed)return 6;
    // A legal wider prefix is accepted and preserved in the consumed offset.
    std::array<std::uint8_t,4> wider{0x40,0x01,0,0xfe};
    auto parsed=q::parse_http3_datagram(wider);
    if(!parsed || parsed->stream_id!=4 || parsed->payload.size()!=2)return 7;
    if(q::parse_proxy_datagram({},true))return 8;
    std::array<std::uint8_t,1> context{3};
    auto unknown=q::parse_proxy_datagram(context,true);
    if(!unknown || unknown->context_id!=3 || !unknown->payload.empty())return 9;
    std::vector<std::uint8_t> jumbo(q::max_udp_payload+2,0);
    auto over=q::parse_proxy_datagram(jumbo,true);
    if(over || over.error()!=q::DatagramError::payload_too_large || !q::parse_proxy_datagram(jumbo,false))return 10;
    auto prefix=q::write_proxy_datagram_prefix(bytes,0,q::max_udp_payload,true);
    if(!prefix || q::write_proxy_datagram_prefix(bytes,0,q::max_udp_payload+1,true) ||
       !q::write_proxy_datagram_prefix(bytes,1,q::max_udp_payload+1,true))return 11;
    bytes[0]=0;auto empty=q::parse_proxy_datagram(std::span(bytes).first(1),true);
    if(!empty || !empty->payload.empty())return 12;
    // The same CONNECT-UDP payload has a stream prefix only on QUIC
    // DATAGRAM; its DATAGRAM capsule begins directly with Context ID.
    std::array<std::uint8_t,5> h3{1,0,'a','b','c'};
    std::array<std::uint8_t,6> capsule{0,4,0,'a','b','c'};
    auto h3_view=q::parse_http3_datagram(h3);
    auto h3_udp=h3_view ? q::parse_proxy_datagram(h3_view->payload,true) : std::expected<q::ProxyDatagramView,q::DatagramError>{std::unexpected(q::DatagramError::malformed)};
    if (!h3_view || h3_view->stream_id != 4 || !h3_udp) return 13;
    m::Reader decoder;
    unsigned count = 0;
    if (!decoder.feed(capsule, false, m::max_udp_payload, [&](m::Capsule kind, m::Bytes data) {
        ++count;
        return kind == m::Capsule::datagram && data.data() == capsule.data() + 3 &&
            std::ranges::equal(data, h3_udp->payload);
    }) || count != 1 || !decoder.complete()) return 14;
    return 0;
}

auto test_capsules() -> int {
    // Unknown capsule, empty context-zero datagram, non-minimal type and length, then another datagram.
    m::Storage wire{0x40,0x2a,3,1,2,3, 0,1,0, 0x80,0,0x40,0,0x40,4,4,5,6,7, 0,2,0,42};
    for (std::size_t chunk = 1; chunk <= wire.size(); ++chunk) {
        m::Reader reader;
        std::vector<m::Storage> data;
        auto emit = [&](m::Capsule kind, m::Bytes body) {
            data.emplace_back(body.begin(), body.end());
            return kind == m::Capsule::datagram;
        };
        for (std::size_t pos = 0; pos < wire.size(); pos += chunk) {
            auto part = std::span(wire).subspan(pos, std::min(chunk, wire.size() - pos));
            if (!reader.feed(part, false, 64, emit)) return 20;
        }
        if (!reader.complete() || data != std::vector<m::Storage>{{}, {42}}) return 21;
    }
    auto accept = [](m::Capsule, m::Bytes) { return true; };
    for (std::size_t n = 1; n < wire.size(); ++n) {
        m::Reader reader;
        if (!reader.feed(std::span(wire).first(n), false, 64, accept)) return 22;
        if (reader.complete() != (n == 6 || n == 9 || n == 19)) return 23;
    }
    for (std::uint64_t value : std::array<std::uint64_t, 9>{0, 1, 63, 64, 16383, 16384,
                                                            (1ull << 30) - 1, 1ull << 30, q::max_varint}) {
        std::array<std::uint8_t, 8> output{}, reference{};
        auto n = m::write_integer(output, value);
        if (q::write_varint(reference, value) != n || reference != output) return 24;
        for (std::size_t split = 0; split < n; ++split) {
            m::Integer integer;
            m::Bytes first = std::span(output).first(split), last = std::span(output).subspan(split, n - split);
            if (integer.read(first) || !first.empty() || integer.read(last) != value || !last.empty() ||
                integer.partial()) return 25;
        }
    }
    m::Storage huge;
    q::append_varint(huge, q::max_varint);
    q::append_varint(huge, q::max_varint);
    m::Reader skipped;
    if (!skipped.feed(huge, true, 64, accept) || skipped.complete()) return 26;
    m::Storage over{1};
    q::append_varint(over, 65536);
    m::Reader limited;
    auto too_large = limited.feed(over, true, 64, accept);
    if (too_large || too_large.error() != m::DecodeError::too_large) return 27;
    for (auto size : {0u, 62u, 63u, 16382u, 16383u, 65527u}) {
        std::array<std::uint8_t, 6> prefix;
        auto view = m::datagram_prefix(prefix, size);
        if (view.front() || view.back() || view.size() != q::varint_size(size + 1) + 2 ||
            q::read_varint(view.subspan(1)).value != size + 1) return 28;
    }
    return 0;
}

auto test_ip_control() -> int {
    m::Address refusal{7,{4,32,{}}};
    if (!refusal.rejection()) return 83;
    refusal.id = 0;
    if (refusal.rejection()) return 84;
    refusal = {9,{6,128,{}}};
    if (!refusal.rejection()) return 85;
    m::Address ipv4{64,{4,24,{192,0,2,0}}};
    m::ControlOutput encoder;
    auto bytes = encoder.addresses(m::Capsule::request, std::span(&ipv4, 1)).subspan(2);
    if (bytes.size() != 8) return 30;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        auto truncated = bytes.first(i);
        if (m::read_address(truncated, true)) return 31;
    }
    auto remaining = bytes;
    auto parsed = m::read_address(remaining, true);
    if (!parsed || parsed->id != 64 || parsed->prefix != ipv4.prefix || !remaining.empty()) return 32;
    m::Storage bad(bytes.begin(), bytes.end());
    bad[6] = 1;
    if (m::decode_addresses(bad, true, 8)) return 33;
    bad = {0,4,192,0,2,0,24};
    if (m::decode_addresses(bad, true, 8) || !m::decode_addresses(bad, false, 8)) return 34;
    m::Address ipv6{q::max_varint, {6,65,{0x20,1,0x0d,0xb8,0,0,0,0,0x80}}};
    m::ControlOutput encoder6;
    auto six = encoder6.addresses(m::Capsule::request, std::span(&ipv6, 1)).subspan(2);
    if (six.size() != 26 || !m::decode_addresses(six, true, 8)) return 35;
    bad.assign_range(six);
    bad[17] = 0x81;
    if (m::decode_addresses(bad, true, 8)) return 36;
    bad[17] = 0x80;
    bad.back() = 129;
    if (m::decode_addresses(bad, true, 8)) return 37;
    if (m::decode_addresses(m::Storage{0,5}, false, 8)) return 38;

    m::Range a{4,6,{192,0,2,0},{192,0,2,127}};
    m::Range b{4,6,{192,0,2,128},{192,0,2,255}};
    auto decode = [](auto const& entries) {
        m::ControlOutput output;
        auto wire = output.routes(entries);
        return m::decode_routes(wire.subspan(1 + q::varint_size(wire.size() - 2)));
    };
    if (!decode(std::array{a,b}) || decode(std::array{a,b,b})) return 39;
    m::ControlOutput routes;
    auto route = routes.routes(std::span(&a, 1)).subspan(2);
    if (route.size() != 10) return 40;
    for (std::size_t i = 0; i < route.size(); ++i) {
        auto truncated = route.first(i);
        if (m::read_route(truncated)) return 41;
    }
    if (m::read_route(route) != a || !route.empty()) return 42;
    b.first[3] = 129;
    b.last[3] = 128;
    if (decode(std::array{b})) return 43;
    auto higher = a;
    higher.protocol = 17;
    if (!decode(std::array{a,higher}) || decode(std::array{a,higher,a})) return 44;
    m::Range v6{6,0,{},{}};
    if (!decode(std::array{a,higher,v6}) || decode(std::array{v6,a})) return 45;
    return 0;
}

auto test_lease_pool() -> int {
    m::LeasePool pool;
    m::Prefix listen{4,32,{10,1,2,3}};
    std::array local{m::Prefix{4,29,{10,1,2,1}}};
    // The listener, local address, broadcast and duplicate pool do not
    // contribute leases. IPv4 and IPv6 exhaust independently.
    for (int i = 0; i < 2; ++i) pool.add({4,29,{10,1,2,0}}, local, listen, false);
    m::Prefix v6{6,128,{0xfd,1}};
    v6.ip[15] = 9;
    pool.add(v6, {}, {}, true);
    using Lease = m::LeasePool::Lease;
    std::optional<Lease> first(std::in_place, pool);
    if (first->addresses().size() != 2 || first->addresses()[0] != m::Prefix{4,32,{10,1,2,2}} ||
        first->addresses()[1] != v6) return 90;
    std::array<std::optional<Lease>, 3> remaining;
    for (std::size_t i = 0; i < remaining.size(); ++i) {
        auto& active = remaining[i].emplace(pool);
        if (active.addresses().size() != 1 || active.addresses()[0].ip[3] != i + 4) return 91;
    }
    Lease unavailable(pool);
    if (!unavailable.addresses().empty()) return 92;
    first.reset();
    Lease replacement(pool);
    auto leased = replacement.addresses();
    if (leased.size() != 2 || leased[0].ip[3] != 2 || leased[1] != v6) return 93;

    m::Solicitation pending;
    auto requests = pending.start(true, true);
    auto response = m::answer(leased, requests.view());
    if (!response || response->count != 2 || response->entries[0].id != 4 ||
        response->entries[1].id != 6 || response->entries[1].prefix != v6) return 94;
    auto invalid = *response;
    invalid.entries[1].id = 7;
    if (pending.acknowledge(invalid.view()) || !pending.acknowledge(response->view()) ||
        pending.acknowledge(response->view())) return 95;
    auto missing = m::answer(leased.first(1), requests.view());
    if (!missing || missing->count != 2 || !missing->entries[1].rejection() || missing->entries[1].id != 6) return 96;
    return 0;
}

auto test_ip_snapshots() -> int {
    Port client(false, true);
    if (!client.open_ip()) return 49;
    auto& stream = client.stream;
    auto feed = [&](m::Bytes bytes) { return client.connection.data(stream, bytes, false); };
    m::Storage first{0,4,192,0,2,0,24}, second{0,4,198,51,100,1,32};
    m::Storage both{1,14};
    both.append_range(first);
    both.append_range(second);
    if (feed(both) || client.addresses.size() != 2 || client.revision != 1) return 50;
    if (feed(both) || client.revision != 1 || client.addresses[1].address.bytes[3] != 1) return 51;
    m::Storage single{1,7};
    single.append_range(first);
    if (feed(single) || client.addresses.size() != 1 || feed(m::Storage{1,0}) || !client.withdrawn ||
        !client.addresses.empty() || feed(both) || client.withdrawn || client.revision != 4) return 52;
    first.front() = 1;
    second.front() = 2;
    m::Storage request = first;
    request.append_range(second);
    m::History history;
    auto result = history.requests(request, false);
    if (history.requests({}, false) || !result || result->count != 2 ||
        result->entries[0].id != 1 || result->entries[1].id != 2) return 53;
    if (history.requests(first, false)) return 54;
    first.front() = 3;
    auto tail = first;
    tail.push_back(0xff);
    if (history.requests(tail, false) || !history.requests(first, false)) return 55;
    first.front() = 4;
    if (!history.requests(first, false)) return 56;
    first.front() = 5;
    if (history.requests(first, false)) return 57;
    m::History duplicate;
    m::Storage repeated = first;
    repeated.append_range(first);
    if (duplicate.requests(repeated, true) || !duplicate.requests(first, true)) return 58;
    if (m::decode_addresses(repeated, false, 1) || m::decode_addresses(repeated, true, 2)) return 59;
    auto route = m::Storage{3,10,4,192,0,2,0,192,0,2,127,0};
    if (feed(route) || client.routes.size() != 1 || client.revision != 5 ||
        feed(route) || client.revision != 5) return 60;
    route[1] = 20;
    route.append_range(m::Storage{4,192,0,2,128,192,0,2,255,6});
    if (feed(route) || client.routes.size() != 2 || feed(m::Storage{3,0}) || !client.routes.empty()) return 61;
    if (feed(route)) return 62;
    auto revision = client.revision;
    route[16] = 127;
    if (feed(route) || client.resets != 1 || client.detached != 1 ||
        client.routes.size() != 2 || client.revision != revision) return 63;
    // An over-limit snapshot cannot become visible.
    m::Storage entries;
    for (unsigned i = 0; i < 17; ++i) {
        auto byte = static_cast<std::uint8_t>(i);
        entries.append_range(m::Storage{4,192,0,2,byte,192,0,2,byte,0});
    }
    if (m::decode_routes(entries) || !m::decode_routes(std::span(entries).first(160))) return 64;
    return 0;
}

auto test_ip_capsules() -> int {
    m::Storage wire{42,3,7,8,9,1,7,0,4,192,0,2,0,24,3,0};
    for (std::size_t chunk = 1; chunk <= wire.size(); ++chunk) {
        m::Reader reader;
        unsigned count = 0;
        auto emit = [&](m::Capsule kind, m::Bytes body) {
            if (++count == 1) return kind == m::Capsule::assign && body.size() == 7 && body[2] == 192;
            return count == 2 && kind == m::Capsule::routes && body.empty();
        };
        for (std::size_t pos = 0; pos < wire.size(); pos += chunk) {
            auto part = std::span(wire).subspan(pos, std::min(chunk, wire.size() - pos));
            if (!reader.feed(part, true, 32, emit)) return 65;
        }
        if (count != 2 || !reader.complete()) return 66;
    }
    for (std::size_t n = 6; n < 14; ++n) {
        m::Reader reader;
        if (!reader.feed(std::span(wire).first(n), true, 32, [](auto, auto) { return false; }) ||
            reader.complete()) return 67;
    }
    return 0;
}

auto test_ip_receiver() -> int {
    m::Storage wire{1,7,0,4,192,0,2,0,24,2,7,1,4,192,0,2,0,24,0,2,0,55,0,2,1,99};
    m::Reader reader;
    std::vector<m::Capsule> events;
    auto emit = [&](m::Capsule kind, m::Bytes body) {
        events.push_back(kind);
        if (kind == m::Capsule::datagram) return body.size() == 1 && body.front() == 55;
        auto entries = m::decode_addresses(body, kind == m::Capsule::request, 2);
        return entries && entries->count == 1 && entries->entries[0].id == (kind == m::Capsule::request);
    };
    for (auto byte : wire) if (!reader.feed({&byte, 1}, true, 32, emit)) return 73;
    if (!reader.complete() || events != std::vector{m::Capsule::assign, m::Capsule::request, m::Capsule::datagram})
        return 74;
    unsigned delivered = 0;
    if (!m::datagram(m::Storage{0,77}, true, 32, [&](m::Bytes bytes) {
        ++delivered; return bytes.size() == 1 && bytes.front() == 77;
    }) || delivered != 1) return 75;

    Port rejected(false, true);
    if (!rejected.open_ip()) return 76;
    auto& app = rejected.connection;
    if (app.data(rejected.stream, std::span(wire).first(9), false) || rejected.revision != 1) return 77;
    rejected.reject = true;
    if (app.data(rejected.stream, m::Storage{1,0,0,2,0,88}, false) || rejected.resets != 1 ||
        rejected.revision != 1 || rejected.addresses.size() != 1 || rejected.detached != 1 ||
        app.data(rejected.stream, std::span(wire).first(9), false) || rejected.publications != 1) return 78;

    Port duplicate(false, true);
    auto request = std::span(wire).subspan(9,9);
    if (!duplicate.open_ip() || duplicate.connection.data(duplicate.stream, request, false) ||
        duplicate.resets || duplicate.connection.data(duplicate.stream, request, false) ||
        duplicate.resets != 1) return 79;
    Port truncated(false, true);
    if (!truncated.open_ip() || truncated.connection.data(truncated.stream, std::span(wire).first(4), true) ||
        truncated.resets != 1 || truncated.publications) return 80;
    m::Reader bounded;
    unsigned count = 0;
    auto short_packet = [&](m::Capsule, m::Bytes bytes) {
        ++count;
        return bytes.size() == 2 && bytes[0] == 9;
    };
    if (!bounded.feed(m::Storage{0,4,0,1,2,3,0,3,0,9,8}, true, 2, short_packet) ||
        count != 1 || !bounded.complete()) return 81;
    for (auto malformed : {m::Storage{0,0,0,2,0,1}, m::Storage{0,4,0xc0,0,0,0}}) {
        m::Reader invalid;
        auto error = invalid.feed(malformed, true, 3, short_packet);
        if (error || error.error() != m::DecodeError::malformed || count != 1) return 82;
    }
    m::Storage wide{0,8,0xc0,0,0,0,0,0,0,0,0,2,0,7};
    m::Reader split;
    m::Storage output;
    for (auto byte : wide)
        if (!split.feed({&byte, 1}, true, 3, [&](m::Capsule, m::Bytes body) {
            output.append_range(body);
            return true;
        })) return 86;
    if (!split.complete() || output != m::Storage{7}) return 87;
    return 0;
}

auto test_ip_route_publication() -> int {
    Port client(false, true);
    if (!client.open_ip()) return 97;
    auto feed = [&](m::Bytes wire) {
        return !client.connection.data(client.stream, wire, false) && !client.resets;
    };
    std::array<m::Range, 3> advertised{{
        {4, 0, {10,0,0,0}, {10,0,0,255}},
        {4, 0, {10,0,1,0}, {10,0,1,255}},
        {6, 17, {0xfd,0x10}, {0xfd,0x11}}
    }};
    auto routes = [&](std::size_t count) {
        m::ControlOutput output;
        return feed(output.routes(std::span(advertised).first(count)));
    };
    std::array<m::Address, 2> leases{{
        {0, {4, 32, {192,0,2,5}}},
        {0, {6, 128, {0xfd,0x12}}}
    }};
    auto assign = [&](std::size_t count) {
        m::ControlOutput output;
        return feed(output.addresses(m::Capsule::assign, std::span(leases).first(count)));
    };

    // Routes can arrive before the first lease. Retain them across a
    // withdrawal and expose only families with usable source addresses.
    if (!routes(3) || !client.withdrawn || !client.routes.empty()) return 98;
    if (!assign(2) || client.withdrawn || client.routes.size() != 3 ||
        client.routes[2].protocol != 17 || client.routes[2].end.bytes[1] != 0x11) return 99;
    if (!assign(1) || client.routes.size() != 2 || client.routes[1].end.family != 4 ||
        client.routes[1].start.address.bytes[2] != 1) return 100;
    if (!assign(0) || !client.withdrawn || !client.routes.empty() ||
        !assign(2) || client.withdrawn || client.routes.size() != 3) return 101;
    if (!routes(2) || client.routes.size() != 2 || client.routes[1].end.bytes[3] != 255 ||
        !routes(3) || client.routes.size() != 3 || client.routes[2].end.family != 6 ||
        client.revision != 7) return 102;
    return 0;
}

auto main() -> int {
    if (auto result = test_datagrams()) return result;
    if (auto result = test_capsules()) return result;
    if (auto result = test_ip_control()) return result;
    if (auto result = test_lease_pool()) return result;
    if (auto result = test_ip_snapshots()) return result;
    if (auto result = test_ip_capsules()) return result;
    if (auto result = test_ip_receiver()) return result;
    if (auto result = test_ip_route_publication()) return result;
    std::println("MASQUE HTTP datagram, capsule and IP control boundaries passed");
}
