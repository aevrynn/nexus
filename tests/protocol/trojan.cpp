#include "../../include/nexus/protocol_admission.h"
import std;
import net.datagram_frame;
#include "../support/trojan_vectors.hpp"

namespace {
    using namespace trojan;
    auto address(Family family,std::string_view text,std::uint16_t port=443) -> Address {
        Address result{family,{},static_cast<std::uint8_t>(text.size()),port};
        std::ranges::copy(text,result.bytes.begin()); return result;
    }
}
auto main() -> int {
    auto const transport=trojan::packet_transport();
    auto const datagram_framing=transport.framing;
    if (transport.kind!=net::PacketTransportKind::framed || transport.needs_uot_request ||
        datagram_framing!=net::DatagramFraming{net::AddressWire::socks,false,true}) return 90;
    constexpr nx_host_v1 host{
        .version = NX_HOST_ABI, .size = sizeof(nx_host_v1),
        .secure_random = [](std::uint8_t* buffer, std::size_t size) {
            std::fill_n(buffer, size, 0x17);
            return 0;
        }
    };
    struct Source { mutable std::size_t calls{}; } source;
    nx_passwords_v1 passwords{NX_PASSWORDS_ABI, sizeof(passwords), &source, 1,
        [](void const* context, std::size_t index, std::uint32_t algorithm, std::uint8_t* out, std::size_t size) {
            if (index || algorithm != NX_SHA224 || size != 28) return -1;
            ++static_cast<Source const*>(context)->calls;
            std::fill_n(out, size, 0xaa);
            return 0;
        }};
    nx_options_v1 options{.version = NX_OPTIONS_ABI, .size = sizeof(nx_options_v1), .passwords = &passwords};
    nx_admission_config settings{
        .version = NX_ADMISSION_ABI, .size = sizeof(nx_admission_config), .options = &options,
        .equal = [](std::uint8_t const* a, std::uint8_t const* b, std::size_t n) -> int {
            return std::equal(a, a + n, b);
        }
    };
    auto listener = Listener::create(host, settings);
    auto outbound = Outbound::create(&passwords);
    if (!listener || !outbound || source.calls != 2 || Outbound::create(nullptr)) return 91;
    auto ipv4=address(Family::ipv4,std::string_view("\x7f\x00\x00\x01",4));
    auto ipv6=address(Family::ipv6,std::string_view("\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",16));
    auto domain=address(Family::domain,"example.test");
    std::array<std::uint8_t,4> payload{0,1,2,255};
    for (auto const& destination:{ipv4,ipv6,domain,address(Family::domain,std::string(255,'x'))}) {
        for (auto command:{Command::tcp,Command::udp}) {
            auto d = target(command, destination);
            Header storage;
            auto size = outbound->write(d, storage);
            if (!size || size > storage.size() || outbound->write(d, std::span(storage).first(size - 1))) return 1;
            std::vector<std::uint8_t> wire(storage.begin(), storage.begin() + size);
            wire.insert(wire.end(), payload.begin(), payload.end());
            std::uint64_t scratch{};
            nx_admission_result result{};
            for (std::size_t split = 0; split < size; ++split) {
                if (listener->step(scratch, wire, split, result) != NX_READ_PREFIX ||
                    result.consumed || result.count <= split || result.count > wire.size()) return 3;
            }
            if (listener->step(scratch, wire, wire.size(), result) != NX_READY ||
                result.consumed != size || result.count || result.principal != 0 || result.fallback != NX_NO_INDEX ||
                result.target.network != d.network || result.target.family != d.family || result.target.port != d.port ||
                result.target.length != d.length || !std::equal(d.host, d.host + d.length, result.target.host) ||
                !std::ranges::equal(std::span(wire).subspan(result.consumed), payload)) return 2;
            if (listener->step(scratch, wire, wire.size(), result) != NX_ADMISSION_REJECT) return 4;
        }
    }
    Header storage;
    auto size = outbound->write(target(Command::tcp, ipv4), storage);
    std::vector<std::uint8_t> header(storage.begin(), storage.begin() + size);
    std::vector<std::uint8_t> expected(56,'a');
    for (auto value:{13,10,1,1,127,0,0,1,1,187,13,10}) expected.push_back(static_cast<std::uint8_t>(value));
    if (header!=expected) return 6;
    for (auto offset:{0u,56u,57u,58u,59u,66u,67u}) {
        auto bad=header; bad[offset]=255;
        std::uint64_t scratch{};
        nx_admission_result result{};
        if (listener->step(scratch, bad, bad.size(), result) != NX_ADMISSION_REJECT) return 7;
    }
    auto no_port=ipv4; no_port.port=0;
    if (outbound->write(target(Command::tcp, no_port), storage) ||
        !outbound->write(target(Command::udp, no_port), storage) ||
        outbound->write(target(static_cast<Command>(127), ipv4), storage)) return 8;
    auto bad=domain; bad.bytes[0]=0;
    if (outbound->write(target(Command::tcp, bad), storage)) return 9;
    nx_destination unspecified{.network = NX_UDP};
    if (outbound->write(unspecified, storage) != 68 || storage[58] != 3 || storage[59] != 1 ||
        !std::ranges::all_of(std::span(storage).subspan(60, 6), [](auto byte) { return !byte; })) return 26;
    unspecified.port = 1;
    if (outbound->write(unspecified, storage) || source.calls != 2) return 27;

    std::array<nx_text_view, 2> alpn{{{"http/1.1", 8}, {"h2", 2}}};
    nx_backend_view fallback{{}, 9, 80};
    std::array<nx_backend_view, 2> overrides{{{{"h2", 2}, 9, 443}, {{"custom", 6}, 9, 444}}};
    settings.alpn = alpn.data();
    settings.alpn_count = alpn.size();
    settings.fallback = &fallback;
    settings.overrides = overrides.data();
    settings.override_count = overrides.size();
    auto fallbacks = Listener::create(host, settings);
    if (!fallbacks) return 28;
    std::size_t count{};
    int required{};
    auto values = fallbacks->admission->preferences(fallbacks->state.get(), &count, &required);
    if (!values || count != 3 || required || std::string_view{values[0].data, values[0].size} != "http/1.1" ||
        std::string_view{values[1].data, values[1].size} != "h2" ||
        std::string_view{values[2].data, values[2].size} != "custom") return 29;
    for (auto [name, index] : {std::pair{"h2", std::size_t{0}}, {"custom", 1}, {"http/1.1", NX_DEFAULT_BACKEND}}) {
        nx_admission_result result{};
        std::uint64_t scratch{};
        if (fallbacks->step(scratch, header, 10, result, true, name) != NX_ADMISSION_FALLBACK ||
            result.fallback != index || result.principal != NX_NO_INDEX || result.consumed) return 30;
    }
    settings.alpn_count = 0;
    for (auto carrier : {NX_CARRIER_HTTP, NX_CARRIER_HTTP_TUNNEL}) {
        settings.carrier = carrier;
        auto filtered = Listener::create(host, settings);
        if (!filtered) return 31;
        auto ids = filtered->admission->preferences(filtered->state.get(), &count, &required);
        if (!ids || count != 1 || !required ||
            std::string_view{ids[0].data, ids[0].size} != (carrier == NX_CARRIER_HTTP_TUNNEL ? "h2" : "http/1.1")) return 32;
        nx_admission_result result{};
        std::uint64_t scratch{};
        if (filtered->step(scratch, header, 10, result, true, "h2") != NX_ADMISSION_REJECT) return 33;
    }
    overrides[1] = overrides[0];
    auto duplicate = Listener::create(host, settings);
    if (duplicate || duplicate.error() != NX_INVALID_ALPN) return 34;
    for (auto const& destination:{ipv4,ipv6,domain}) for (auto size:{0u,1u,4096u,65535u}) {
        std::vector<std::uint8_t> data(size,173);
        auto frame=net::encode_datagram(datagram_framing,destination,data);
        if (!frame) return 10;
        auto pair=*frame; pair.insert(pair.end(),frame->begin(),frame->end());
        net::DatagramDecoder decoder(datagram_framing);
        std::size_t consumed=0;
        while (consumed<frame->size()) {
            auto fed=decoder.feed(std::span(pair).subspan(consumed,std::min(std::size_t{7},pair.size()-consumed)));
            consumed+=fed.consumed;
            if (fed.status!=net::DatagramStatus::incomplete && fed.status!=net::DatagramStatus::accepted) return 11;
            if (!fed.consumed) return 12;
        }
        auto packet=decoder.packet();
        if (consumed!=frame->size() || !packet || packet->destination!=destination ||
            !std::ranges::equal(packet->payload,data) || decoder.feed(pair).consumed) return 13;
        if (!decoder.consume() || !decoder.at_boundary() || decoder.feed(*frame).status!=net::DatagramStatus::accepted) return 14;
        // A retained frame can be drained before the next input is read.
        auto held=decoder.next(pair);
        if (held.status!=net::DatagramStatus::accepted || held.consumed || !decoder.at_boundary() ||
            !std::ranges::equal(held.payload,data)) return 18;
        for (std::size_t offset:{std::size_t{0},frame->size()}) {
            auto direct=decoder.next(std::span(pair).subspan(offset));
            if (direct.status!=net::DatagramStatus::accepted || direct.consumed!=frame->size() ||
                direct.destination!=destination || direct.payload.data()!=pair.data()+offset+frame->size()-size ||
                !std::ranges::equal(direct.payload,data) || !decoder.at_boundary()) return 19;
        }
    }
    for (auto mode:{datagram_framing,net::DatagramFraming{net::AddressWire::socks},
            net::DatagramFraming{},net::DatagramFraming{net::AddressWire::uot,true},
            net::DatagramFraming{net::AddressWire::packetaddr}}) {
        for (auto const& destination:{ipv4,ipv6,domain}) {
            if (mode.address==net::AddressWire::packetaddr && destination.family==Family::domain) continue;
            auto encoded=*net::encode_datagram(mode,destination,payload);
            net::DatagramDecoder decoder(mode,destination,payload.size());
            for (std::size_t cut=1;cut<encoded.size();++cut) {
                auto pair=encoded;
                pair.insert(pair.end(),encoded.begin(),encoded.end());
                auto first=decoder.next(std::span(pair).first(cut));
                if (first.status!=net::DatagramStatus::incomplete || first.consumed!=cut || decoder.at_boundary()) return 20;
                auto last=decoder.next(std::span(pair).subspan(cut));
                std::fill_n(pair.begin(),encoded.size(),0);
                if (last.status!=net::DatagramStatus::accepted || last.consumed!=encoded.size()-cut ||
                    last.destination!=destination || !std::ranges::equal(last.payload,payload) || !decoder.at_boundary()) return 21;
                auto direct=decoder.next(std::span(pair).subspan(encoded.size()));
                if (direct.status!=net::DatagramStatus::accepted || direct.consumed!=encoded.size() ||
                    direct.payload.data()!=pair.data()+pair.size()-payload.size() || direct.destination!=destination) return 22;
            }
            decoder.close();
            if (decoder.next(encoded).status!=net::DatagramStatus::closed) return 23;
            net::DatagramDecoder limit(mode,destination,payload.size()-1);
            if (limit.next(encoded).status!=net::DatagramStatus::too_large || limit.at_boundary() ||
                limit.next(encoded).consumed || limit.feed(encoded).status!=net::DatagramStatus::too_large) return 24;
        }
    }
    auto frame=*net::encode_datagram(datagram_framing,ipv4,payload);
    std::vector<std::uint8_t> expected_frame{1,127,0,0,1,1,187,0,4,13,10,0,1,2,255};
    if (frame!=expected_frame) return 15;
    frame[9]=0;
    net::DatagramDecoder malformed(datagram_framing);
    if (malformed.feed(frame).status!=net::DatagramStatus::invalid_frame || malformed.at_boundary()) return 16;
    net::DatagramDecoder invalid(datagram_framing);
    if (invalid.next(frame).status!=net::DatagramStatus::invalid_frame ||
        invalid.next(expected_frame).status!=net::DatagramStatus::invalid_frame) return 25;
    net::DatagramDecoder limited(datagram_framing,{},3);
    if (limited.feed(expected_frame).status!=net::DatagramStatus::too_large) return 17;
    std::println("Trojan request vectors, fragmented headers, UDP framing, boundaries and limits passed");
}
