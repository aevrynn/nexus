#include "../include/nexus/protocol_quic_profile.h"
import std;
import quic.varint;
import plugin.hysteria2.wire;
#include "support/hy2_wire.hpp"
namespace h=hy2_plugin;
namespace q=quic;
auto emit(std::string_view name,std::span<std::uint8_t const> bytes) -> void {
    constexpr std::string_view digits="0123456789abcdef";
    std::cout<<name<<' ';
    for (auto byte:bytes) std::cout<<digits[byte>>4]<<digits[byte&15];
    std::cout<<'\n';
}
auto main() -> int {
    for (auto value:std::array<std::uint64_t,9>{0,37,63,64,16383,16384,1073741823,1073741824,q::max_varint}) {
        std::vector<std::uint8_t> bytes;
        if (!q::append_varint(bytes,value)) return 1;
        emit(std::format("varint-{}",value),bytes);
    }
    for (auto address:{"example.test:443","[2001:db8::1]:53"}) {
        auto bytes=hy2_test::header(h::connect_type,address,std::array<std::uint8_t,3>{0,1,255});
        if (!bytes) return 2; emit(std::string("request-")+address,*bytes);
    }
    auto success=hy2_test::header(0);
    auto failure=hy2_test::header(1,"connection refused",std::array<std::uint8_t,3>{1,2,3});
    if (!success || !failure) return 3;
    emit("response-success",*success); emit("response-error",*failure);
    std::array<std::uint8_t,5> payload{0,1,127,128,255};
    auto udp=hy2_test::datagram({0x01020304,0x0506,127,1,"example.test:53",payload});
    auto fragmented=hy2_test::datagram({0x01020304,0xffff,2,3,"[2001:db8::1]:53",payload});
    if (!udp || !fragmented) return 4;
    emit("udp-single",*udp); emit("udp-fragment",*fragmented);
}

