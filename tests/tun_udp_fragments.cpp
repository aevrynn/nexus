import std;
import packet;
import cli.tun_udp_fragments;
import cli.tun_udp_reply_fragments;

using cli::tun_enabled::TunUdpFragments;
using packet::Bytes;

static auto put16(Bytes& p, std::size_t i, std::size_t n) -> void {
    p[i] = static_cast<std::uint8_t>(n >> 8);
    p[i+1] = static_cast<std::uint8_t>(n);
}

static auto fragment(Bytes const& packet, std::size_t start, std::size_t length, bool more, bool hop) -> Bytes {
    auto prefix = hop ? 48u : 40u;
    Bytes part(prefix + 8 + length);
    std::copy_n(packet.begin(), 40, part.begin());
    put16(part, 4, part.size()-40);
    part[6] = hop ? 0 : 44;
    if (hop) part[40] = 44;
    part[prefix] = 17;
    put16(part, prefix+2, start | std::size_t(more));
    std::copy_n(packet.begin()+40+start, length, part.begin()+prefix+8);
    return part;
}

int main() {
    auto now = std::chrono::steady_clock::now();
    auto whole = packet::make_udp6({}, {}, 1234, 4321, Bytes(65527, 0xab), 65575);
    if (!whole) return 1;
    auto first = fragment(*whole, 0, 32768, true, false);
    auto last = fragment(*whole, 32768, 32767, false, false);
    for (bool reverse : {false, true}) {
        TunUdpFragments sets;
        if (sets.feed(reverse ? last : first, now)) return 2;
        auto out = sets.feed(reverse ? first : last, now);
        if (!out || *out != *whole || !packet::parse_udp6(*out)) return 3;
        if (sets.feed(reverse ? last : fragment(*whole, 0, 32768, true, true), now)) return 4;
        if (sets.feed(reverse ? fragment(*whole, 0, 32768, true, true) : last, now)) return 5;
    }
    TunUdpFragments sets;
    if (sets.feed(first, now) || sets.feed(first, now) || sets.feed(last, now)) return 6;
    sets.expire(now + std::chrono::seconds(16));
    if (sets.feed(first, now) || sets.feed(last, now) != whole.value()) return 7;
    auto small = packet::make_udp6({}, {}, 1234, 4321, Bytes(15, 42));
    if (!small || sets.feed(fragment(*small, 0, 23, false, false), now) != *small) return 8;
    auto v4 = packet::make_udp4({}, {}, 1234, 4321, Bytes(65507, 0xcd), 65535);
    if (!v4) return 9;
    auto part4 = [&](std::size_t offset, std::size_t length, bool more) {
        Bytes part(v4->begin(), v4->begin()+20);
        part.insert(part.end(), v4->begin()+20+offset, v4->begin()+20+offset+length);
        put16(part, 2, part.size());
        put16(part, 6, offset/8 | (more ? 0x2000u : 0u));
        put16(part, 10, 0);
        put16(part, 10, packet::internet_checksum(std::span(part).first(20)));
        return part;
    };
    if (sets.feed(part4(32768,32747,false), now)) return 10;
    auto complete = sets.feed(part4(0,32768,true), now);
    if (!complete || !packet::parse_udp4(*complete) || complete->size()!=65535) return 11;
    // A blocked fragment group is retried intact, with no partial delivery.
    using cli::tun_enabled::TunUdpReplyFragments;
    for (bool ipv6 : {false, true}) {
        TunUdpReplyFragments replies;
        auto udp = ipv6 ? packet::make_udp6({}, {}, 4321, 1234, Bytes(100, 0x6b), 1500)
                        : packet::make_udp4({}, {}, 4321, 1234, Bytes(100, 0x6b), 1500);
        if (!udp) return 12;
        auto const mtu = ipv6 ? 112u : 84u;
        auto const total = 108u + 2 * (ipv6 ? 48u : 20u);
        for (bool byte_limit : {false, true}) {
            packet::MemoryLink link({mtu, byte_limit ? 3u : 2u, byte_limit ? total : total + 1});
            if (!link.send_owned(packet::Side::second, Bytes{0x7b})) return 13;
            if (!replies.send(link, *udp, mtu) || !replies.blocked() || replies.flush(link, mtu)) return 14;
            if (replies.send(link, *udp, mtu)) return 15;
            auto old = link.receive(packet::Side::first);
            auto empty = link.receive(packet::Side::first);
            if (!old || !*old || **old != Bytes{0x7b} || !empty || *empty) return 16;
            if (!replies.flush(link, mtu) || replies.blocked()) return 17;
            auto a = link.receive(packet::Side::first), b = link.receive(packet::Side::first);
            if (!a || !*a || !b || !*b || (**a).size() + (**b).size() != total) return 18;
            if (sets.feed(**a, now)) return 19;
            auto restored = sets.feed(**b, now);
            if (!restored) return 20;
            if (ipv6) {
                if (*restored != *udp) return 21;
            } else if (!packet::parse_udp4(*restored) ||
                       !std::ranges::equal(std::span(*restored).subspan(20), std::span(*udp).subspan(20))) return 22;
        }
        packet::MemoryLink tiny({mtu, 1, total});
        if (replies.send(tiny, *udp, mtu) || replies.blocked()) return 23;
        if (!replies.send(tiny, *small, mtu) || !replies.send(tiny, *small, mtu) || !replies.blocked()) return 24;
        auto one = tiny.receive(packet::Side::first);
        if (!one || !*one || **one != *small || !replies.flush(tiny, mtu)) return 25;
        auto two = tiny.receive(packet::Side::first);
        if (!two || !*two || **two != *small || replies.blocked()) return 26;
    }
    std::println("IPv4 and IPv6 UDP maximum payload, ordering, extension limits, overlap, expiry and atomic fragments passed");
}
