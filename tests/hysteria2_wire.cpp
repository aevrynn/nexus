#include "../include/nexus/protocol_quic_profile.h"
import std;
import quic.varint;
import plugin.hysteria2.wire;
#include "support/hy2_wire.hpp"

namespace h = hy2_plugin;
namespace q = quic;

auto split_headers(h::Bytes header, h::Parse expected, std::string_view text) -> bool {
    auto request = expected == h::Parse::request;
    std::vector<std::uint8_t> input(header.begin(), header.end());
    input.insert(input.end(), {'d','a','t','a'});
    for (std::size_t split = 0; split <= header.size(); ++split) {
        h::Header decoder;
        auto head = h::Bytes(input).first(split);
        auto tail = h::Bytes(input).subspan(split);
        auto first = decoder.feed(head, request, true, false);
        if (first != (split == header.size() ? expected : h::Parse::more) || !head.empty()) return false;
        if (decoder.feed(tail, request, true, true) != expected || tail.data() != input.data() + header.size() ||
            tail.size() != 4 || (request && decoder.address() != text)) return false;
    }
    h::Header bytewise;
    for (std::size_t i = 0; i < header.size(); ++i) {
        auto slice = header.subspan(i, 1);
        if (bytewise.feed(slice, request, true, false) != (i+1 == header.size() ? expected : h::Parse::more) ||
            !slice.empty()) return false;
    }
    for (std::size_t n = 0; n < header.size(); ++n) {
        h::Header truncated;
        auto slice = header.first(n);
        if (truncated.feed(slice, request, true, true) != h::Parse::malformed) return false;
    }
    return true;
}

auto main() -> int {
    for (auto address : {"example.test:443","127.0.0.1:1","[2001:db8::1]:65535"}) {
        for (auto padding : {0u,1u,64u,4096u}) {
            auto wire = hy2_test::header(h::connect_type, address, std::vector<std::uint8_t>(padding, 0xa5));
            if (!wire || !split_headers(*wire, h::Parse::request, address)) return 1;
        }
    }
    for (auto status : {0,1}) for (auto size : {0u,1u,64u,2048u}) {
        std::string message(size,'m');
        for (auto padding : {0u,1u,128u,4096u}) {
            auto wire = hy2_test::header(status, message, std::vector<std::uint8_t>(padding, 0xa5));
            if (!wire || !split_headers(*wire, status ? h::Parse::rejected : h::Parse::accepted, message)) return 2;
        }
    }
    auto request = hy2_test::header(h::connect_type, "example.test:443", std::array<std::uint8_t,3>{0,1,2});
    std::vector<std::uint8_t> fixed{0x44,0x01,16,'e','x','a','m','p','l','e','.','t','e','s','t',':','4','4','3',3,0,1,2};
    if (!request || *request != fixed || hy2_test::header(0) != std::vector<std::uint8_t>{0,0,0}) return 4;
    if (hy2_test::header(h::connect_type, "") || hy2_test::header(h::connect_type, std::string(2049,'a')) ||
        hy2_test::header(h::connect_type, "x:1", std::vector<std::uint8_t>(4097)) ||
        hy2_test::header(2) || hy2_test::header(1, std::string(2049,'x'))) return 5;
    for (auto width : {2u,4u,8u}) {
        std::array<std::uint8_t,8> bytes{};
        std::vector<std::uint8_t> wire;
        auto append = [&](std::uint64_t value) {
            auto size = q::write_varint(bytes,value,width);
            wire.insert(wire.end(), bytes.begin(), bytes.begin()+*size);
        };
        append(h::connect_type); append(3); wire.insert(wire.end(),{'x',':','1'}); append(0);
        if (!split_headers(wire, h::Parse::request, "x:1")) return 6;
    }
    for (auto const& bad : std::vector<std::vector<std::uint8_t>>{{0x44,1,0},{0x44,1,0x48,1},{0x44,1,1,'x',0x50,1}}) {
        auto slice = h::Bytes(bad);
        h::Header decoder;
        if (decoder.feed(slice,true,true,true) != h::Parse::malformed) return 7;
    }
    h::Header decoder;
    std::array<std::uint8_t,1> invalid{2};
    auto bad = h::Bytes(invalid);
    if (decoder.feed(bad,false,true,true) != h::Parse::malformed) return 8;
    std::println("Hy2 TCP vectors, arbitrary fragments, legal varints, padding and payload suffix passed");
}
