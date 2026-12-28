import std;
import crypto;
import tls.schedule;
import tuic.wire;

namespace t = tuic;
namespace c = ::crypto;

static auto check_fragments(t::TargetAddress const& addr) -> bool {
    auto const header = 10 + *t::encoded_address_size(addr);
    for (auto size : {0u, 1u, 2048u, 2049u, 65535u}) {
        std::vector<std::uint8_t> payload(size);
        std::iota(payload.begin(), payload.end(), std::uint8_t{0});
        auto const limit = header + 2048;
        auto const expected = std::max(1u, (size + 2047) / 2048);
        unsigned calls = 0;
        auto result = t::for_each_udp_fragment(7, 9, addr, payload, limit, [&](t::UdpFragment const& f) {
            if (f.count != expected || f.index != calls++) return false;
            auto chunk = std::span(payload).subspan(f.index * 2048u);
            auto ref = t::encode_packet(7, 9, f.count, f.index, addr, chunk.first(std::min<std::size_t>(chunk.size(), 2048)));
            std::vector<std::uint8_t> out(f.size());
            if (!ref || f.write(std::span(out).first(out.size()-1)) || !f.write(out) || out != *ref) return false;
            out.clear();
            f.assign(out);
            return out == *ref;
        });
        if (!result || !*result || calls != expected) return false;
    }
    unsigned calls = 0;
    auto stop = [&](t::UdpFragment const&) { ++calls; return false; };
    std::array<std::uint8_t,65> data{};
    if (t::for_each_udp_fragment(0,0,addr,data,header,stop) ||
        t::for_each_udp_fragment(0,0,addr,data,header+1,stop) || calls) return false;
    auto result = t::for_each_udp_fragment(0,0,addr,data,header+2,stop);
    return result && !*result && calls == 1;
}

int main() {
    // 1. RFC 8446 Exporter + TUIC v5 32-byte auth token derivation & roundtrip.
    std::array<std::uint8_t, 32> master{};
    std::array<std::uint8_t, 32> sf_transcript{};
    for (std::size_t i = 0; i < 32; ++i) {
        master[i] = static_cast<std::uint8_t>(0x10 + i);
        sf_transcript[i] = static_cast<std::uint8_t>(0x80 + i);
    }
    auto exp_master = tls::exporter_master_secret(c::Hash::sha256, master, sf_transcript);
    if (!exp_master) return 1;
    std::array<std::uint8_t, 16> uuid{0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4,
                                      0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00};
    auto tok1 = t::derive_auth_token(c::Hash::sha256, exp_master->view(), uuid, "tuic-secret");
    auto tok2 = t::derive_auth_token(c::Hash::sha256, exp_master->view(), uuid, "tuic-secret");
    auto tok_wrong = t::derive_auth_token(c::Hash::sha256, exp_master->view(), uuid, "other-secret");
    if (!tok1 || !tok2 || !tok_wrong || *tok1 != *tok2 || *tok1 == *tok_wrong) return 2;

    t::Authenticate auth{uuid, *tok1};
    auto auth_wire = t::encode_authenticate(auth);
    auto auth_decoded = t::decode_authenticate(auth_wire);
    if (!auth_decoded || *auth_decoded != auth) return 3;
    if (t::decode_authenticate(std::span(auth_wire).first(49)).error() != t::WireError::incomplete) return 4;

    // 2. Connect (Domain, IPv4, IPv6; reject AddressType::none), Dissociate, Heartbeat.
    t::TargetAddress dom{t::AddressType::domain, "example.com", {}, 443};
    t::TargetAddress v4{t::AddressType::ipv4, {}, {127, 0, 0, 1}, 8443};
    t::TargetAddress v6{t::AddressType::ipv6, {}, {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 53};
    std::array<std::uint8_t, t::max_connect_size> buffer;
    t::TargetAddress longest{t::AddressType::domain, std::string(255, 'a'), {}, 65535};
    if (!check_fragments(longest) || !check_fragments(v4) || !check_fragments(v6)) return 30;
    for (auto const& addr : {dom, v4, v6, longest}) {
        auto enc = t::encode_connect(addr, buffer);
        if (!enc || enc->data() != buffer.data() || (addr == longest && enc->size() != buffer.size())) return 5;
        auto owned = t::encode_connect(addr);
        if (!owned || !std::ranges::equal(*owned, *enc)) return 5;
        std::vector<std::uint8_t> address{t::version, static_cast<std::uint8_t>(t::Command::connect)};
        if (!t::encode_address(addr, address) || address != *owned) return 5;
        buffer.fill(0x55);
        auto short_result = t::encode_connect(addr, std::span(buffer).first(owned->size() - 1));
        if (short_result || short_result.error() != t::WireError::too_large ||
            !std::ranges::all_of(buffer, [](auto b) { return b == 0x55; })) return 5;
        enc = t::encode_connect(addr, std::span(buffer).first(owned->size()));
        if (!enc || !std::ranges::equal(*enc, *owned)) return 5;
        auto dec = t::decode_connect(*enc);
        if (!dec || dec->first != addr || dec->second != enc->size()) return 6;
    }
    longest.domain.push_back('b');
    for (auto const& invalid : {t::TargetAddress{}, longest, t::TargetAddress{t::AddressType::domain, {}, {}, 443}}) {
        auto enc = t::encode_connect(invalid, buffer);
        if (enc || enc.error() != t::WireError::invalid || t::encode_connect(invalid)) return 7;
    }

    auto dissoc = t::encode_dissociate(0x1234);
    auto dissoc_dec = t::decode_dissociate(dissoc);
    if (!dissoc_dec || *dissoc_dec != 0x1234) return 8;
    auto hb = t::encode_heartbeat();
    if (!t::decode_heartbeat(hb)) return 9;

    // 3. UDP fragmentation, out-of-order reassembly, duplicate/conflict guards.
    std::vector<std::uint8_t> udp_payload(1400);
    for (std::size_t i = 0; i < udp_payload.size(); ++i) udp_payload[i] = static_cast<std::uint8_t>(i ^ 0x5a);
    auto frags = t::fragment_udp_packet(7, 42, dom, udp_payload, 500);
    if (!frags || frags->size() < 3) return 10;

    t::UdpDefragmenter defrag;
    // Feed in reverse order (last fragment first, first fragment last).
    for (std::size_t idx = frags->size(); idx-- > 0;) {
        auto pkt = t::decode_packet((*frags)[idx]);
        if (!pkt) return 11;
        auto step = defrag.feed(*pkt);
        if (!step) return 12;
        if (idx > 0 && step->has_value()) return 13;
        if (idx == 0) {
            if (!step->has_value()) return 14;
            if ((*step)->assoc_id != 7 || (*step)->packet_id != 42 ||
                (*step)->destination != dom || (*step)->payload != udp_payload) return 15;
        }
    }
    if (defrag.active_entries() != 0) return 16;

    // Partial packet duplicate rejection & association cleanup.
    auto p0 = t::decode_packet((*frags)[0]);
    if (!p0) return 17;
    if (!defrag.feed(*p0) || defrag.active_entries() != 1) return 18;
    if (defrag.feed(*p0).error() != t::WireError::duplicate) return 19;
    defrag.clear_association(7);
    if (defrag.active_entries() != 0) return 20;

    // Complete in the middle, including an empty retained fragment.
    std::array<std::uint8_t, 2> tail{3, 4}, middle{1, 2};
    if (!defrag.feed({{7, 43, 3, 2, 2, {}}, tail}) ||
        !defrag.feed({{7, 43, 3, 0, 0, dom}, {}})) return 21;
    auto done = defrag.feed({{7, 43, 3, 1, 2, {}}, middle});
    if (!done || !*done || (*done)->destination != dom || defrag.active_entries() ||
        (*done)->payload != std::vector<std::uint8_t>{1, 2, 3, 4}) return 22;

    // A deadline belongs to the first fragment, independently of later
    // fragments, unrelated single packets, and arrival order.
    constexpr auto ttl = t::defrag_entry_ttl_ns;
    if (!defrag.feed({{7, 44, 3, 0, 2, dom}, middle}, 10) ||
        !defrag.feed({{8, 44, 2, 1, 2, {}}, tail}, 20) ||
        !defrag.feed({{7, 44, 3, 1, 2, {}}, middle}, 30) ||
        defrag.next_expiry_ns() != 10 + ttl) return 23;
    defrag.expire(10 + ttl - 1);
    if (defrag.active_entries() != 2) return 24;
    defrag.expire(10 + ttl);
    if (defrag.active_entries() != 1 || defrag.next_expiry_ns() != 20 + ttl) return 25;
    done = defrag.feed({{8, 44, 2, 0, 2, dom}, middle}, 11 + ttl);
    if (!done || !*done || (*done)->payload != std::vector<std::uint8_t>{1, 2, 3, 4} ||
        defrag.active_entries() || defrag.next_expiry_ns()) return 26;
    if (!defrag.feed({{9, 44, 2, 0, 2, dom}, middle}, 12 + ttl) ||
        !defrag.feed({{9, 45, 1, 0, 2, dom}, middle}, 12 + ttl * 2) ||
        defrag.active_entries() || defrag.next_expiry_ns()) return 27;
    for (std::uint16_t id = 0; id < t::max_defrag_entries; ++id) {
        if (!defrag.feed({{id, 50, 2, 1, 2, {}}, tail}, 100 + id)) return 28;
    }
    if (!defrag.feed({{1000, 50, 2, 1, 2, {}}, tail}, 200) ||
        defrag.active_entries() != t::max_defrag_entries || defrag.next_expiry_ns() != 101 + ttl) return 29;
    defrag.clear_association(1);
    if (defrag.active_entries() != t::max_defrag_entries - 1 || defrag.next_expiry_ns() != 102 + ttl) return 31;
    defrag.expire(200 + ttl);
    if (defrag.active_entries() || defrag.next_expiry_ns()) return 32;
    // Mixed expiry and dissociation must keep the minimum deadline even
    // when erasing a slot swaps another unvisited packet into its place.
    for (std::uint16_t i=0;i<8;++i) {
        if (!defrag.feed({{static_cast<std::uint16_t>(i%3),i,2,1,2,{}},tail},500+i)) return 33;
    }
    defrag.clear_association(0);
    if (defrag.active_entries()!=5 || defrag.next_expiry_ns()!=501+ttl) return 34;
    defrag.expire(504+ttl);
    if (defrag.active_entries()!=2 || defrag.next_expiry_ns()!=505+ttl) return 35;
    done=defrag.feed({{2,5,2,0,2,dom},middle},504+ttl);
    if (!done || !*done || (*done)->payload!=std::vector<std::uint8_t>{1,2,3,4} ||
        defrag.active_entries()!=1 || defrag.next_expiry_ns()!=507+ttl) return 36;
    defrag.clear();
    if (defrag.next_expiry_ns() || defrag.active_entries()) return 37;

    std::println("TUIC v5 TLS exporter token, commands, address encoding and UDP defragmentation passed");
}
