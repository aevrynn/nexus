#include "../include/nexus/protocol_proxy_request.h"
import std;
import net.udp_association;
import relay.plugin;

namespace s = net::associated_udp;

static auto exchange(s::DatagramCodec const& api, std::span<std::uint8_t const> wire,
                     std::vector<std::uint8_t>& output, nx_destination& target) -> bool {
    std::array<std::uint8_t, NX_PROXY_REQUEST_MAX> scratch;
    nx_proxy_credentials auth{};
    std::uint64_t state = 0;
    std::size_t received = 0;
    for (unsigned step = 0; step < 20; ++step) {
        std::size_t count = 0;
        auto op = api.step(&state, &auth, &target, scratch.data(), api.capacity, received, &count);
        if (op == NX_READY) return !count && wire.empty();
        if (op == NX_READ_PREFIX && count > received && count <= api.capacity && count - received <= wire.size()) {
            auto add = count - received;
            std::ranges::copy(wire.first(add), scratch.begin() + static_cast<std::ptrdiff_t>(received));
            wire = wire.subspan(add);
            received = count;
        } else if (op == NX_WRITE && count && count <= api.capacity) {
            output.insert(output.end(), scratch.begin(), scratch.begin() + static_cast<std::ptrdiff_t>(count));
            received = 0;
        } else return false;
    }
    return false;
}

static auto request_tests(s::DatagramCodec const& api) -> bool {
    for (auto [type,length] : {std::pair{1,4}, std::pair{4,16}, std::pair{3,1}, std::pair{3,255}}) {
        for (auto command : {1, 3}) {
            std::vector<std::uint8_t> wire{5, 1, 0, 5, static_cast<std::uint8_t>(command), 0,
                                           static_cast<std::uint8_t>(type)};
            if (type == 3) wire.push_back(static_cast<std::uint8_t>(length));
            wire.insert(wire.end(), length, 'a');
            wire.insert(wire.end(), {0x12, 0x34});
            std::vector<std::uint8_t> output;
            nx_destination target{};
            for (std::size_t n = 0; n < wire.size(); ++n) {
                if (exchange(api, std::span(wire).first(n), output, target)) return false;
                output.clear();
            }
            if (!exchange(api, wire, output, target) || output != std::vector<std::uint8_t>{5, 0} ||
                target.network != (command == 1 ? NX_TCP : NX_UDP) || target.port != 0x1234 ||
                target.length != length || target.family != (type == 1 ? 4 : type == 4 ? 6 : 0)) return false;
        }
    }
    for (auto wire : std::vector<std::vector<std::uint8_t>>{{4}, {5,0}, {5,1,2},
             {5,1,0,5,2,0,1}, {5,1,0,5,1,0,9}, {5,1,0,5,1,0,3,0}}) {
        std::vector<std::uint8_t> output;
        nx_destination target{};
        if (exchange(api, wire, output, target)) return false;
    }
    return true;
}

static auto udp_tests(s::DatagramCodec const& codec) -> bool {
    using enum s::Status;
    for (auto [type,length] : {std::pair{1,4}, std::pair{4,16}, std::pair{3,1}, std::pair{3,255}}) {
        std::vector<std::uint8_t> wire{0,0,0,static_cast<std::uint8_t>(type)};
        if (type==3) wire.push_back(static_cast<std::uint8_t>(length));
        for (int i=0;i<length;++i) wire.push_back(static_cast<std::uint8_t>(i));
        wire.push_back(0x12); wire.push_back(0x34);
        auto header=wire.size();
        for (std::size_t n=0;n<header;++n) {
            auto partial=s::parse_udp_datagram(codec, std::span(wire).first(n));
            if (partial || partial.error()!=incomplete) return false;
        }
        auto empty=s::parse_udp_datagram(codec, wire);
        if (!empty || !empty->data.empty()) return false;
        wire.insert(wire.end(),{0,1,255});
        auto decoded=s::parse_udp_datagram(codec, wire);
        if (!decoded || decoded->family!=(type==1 ? 4 : type==4 ? 6 : 0) || decoded->address_length!=length || decoded->port!=0x1234 ||
            decoded->data.data()!=wire.data()+header || !std::ranges::equal(decoded->data,std::array<std::uint8_t,3>{0,1,255})) return false;
        auto encoded=s::encode_udp_datagram(codec, *decoded);
        if (!encoded || *encoded!=wire) return false;
    }
    for (auto [wire,error] : std::vector<std::pair<std::vector<std::uint8_t>,s::Status>>{
             {{1,0,0,1},invalid_reserved}, {{0,1,0,1},invalid_reserved},
             {{0,0,1,1},unsupported_fragment}, {{0,0,0x80,1},unsupported_fragment},
             {{0,0,0,2},unsupported_address}, {{0,0,0,3,0},invalid_address}}) {
        auto parsed=s::parse_udp_datagram(codec, wire);
        if (parsed || parsed.error()!=error) return false;
    }
    s::UdpDatagram invalid;
    if (s::encode_udp_datagram(codec, invalid).error()!=unsupported_address) return false;
    invalid.family=4; invalid.address_length=3;
    if (s::encode_udp_datagram(codec, invalid).error()!=invalid_address) return false;
    invalid.family=6; invalid.address_length=15;
    if (s::encode_udp_datagram(codec, invalid).error()!=invalid_address) return false;
    invalid.family=0; invalid.address_length=0;
    return s::encode_udp_datagram(codec, invalid).error()==invalid_address;
}

static auto udp_association_tests(s::DatagramCodec const& codec) -> bool {
    using enum s::Status;
    s::UdpPeer tcp{4,{127,0,0,1},4444}, hint{4,{},0};
    auto association=s::UdpAssociation::create(tcp,hint, codec);
    if (!association || association->client_peer()) return false;
    s::UdpPeer first{4,{127,0,0,1},5000}, second{4,{127,0,0,1},5001}, stranger{4,{127,0,0,2},5000};
    std::vector<std::uint8_t> valid{0,0,0,1,1,2,3,4,0,53,'x'}, fragment=valid;
    fragment[2]=1;
    if (association->admit(first,fragment).error()!=unsupported_fragment ||
        association->admit(stranger,valid).error()!=unauthorized_source || association->client_peer()) return false;
    // Malformed traffic did not claim the unknown port.
    auto admitted=association->admit(second,valid);
    if (!admitted || admitted->port!=53 || !std::ranges::equal(admitted->data,std::array<std::uint8_t,1>{'x'}) ||
        association->admit(first,valid).error()!=unauthorized_source || association->client_peer()!=second) return false;
    auto moved=std::move(*association);
    if (association->client_peer() || association->admit(second,valid).error()!=association_closed ||
        moved.client_peer()!=second || !moved.admit(second,valid)) return false;
    moved.close();
    if (moved.client_peer() || moved.admit(second,valid).error()!=association_closed) return false;
    hint=tcp; hint.port=5000;
    auto fixed=s::UdpAssociation::create(tcp,hint, codec);
    if (!fixed || fixed->client_peer() || fixed->admit(second,valid).error()!=unauthorized_source ||
        !fixed->admit(first,valid) || fixed->client_peer()!=first) return false;
    hint.address[3]=2;
    if (s::UdpAssociation::create(tcp,hint, codec).error()!=unauthorized_source) return false;
    hint={6,{},0};
    if (!s::UdpAssociation::create(tcp,hint, codec)) return false;
    first.address[4]=1;
    if (fixed->admit(first,valid).error()!=unauthorized_source) return false;
    s::UdpPeer tcp6{6,{0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1},443};
    auto ipv6=s::UdpAssociation::create(tcp6,{4,{},0}, codec);
    tcp6.port=6000;
    if (!ipv6 || !ipv6->admit(tcp6,valid)) return false;
    tcp6.address[15]=2;
    return ipv6->admit(tcp6,valid).error()==unauthorized_source;
}

static auto udp_target_tests(s::DatagramCodec const& codec) -> bool {
    using enum s::Status;
    auto association=s::UdpAssociation::create({4,{127,0,0,1},1},{4,{},0}, codec);
    if (!association) return false;
    s::UdpPeer target{4,{192,0,2,1},53}, other=target; other.port=54;
    auto first=association->begin_send(target);
    if (!first || association->accepts_reply(target) || association->begin_send(target).error()!=send_in_progress ||
        association->accepts_reply(other) || !association->finish_send(*first,false) || association->accepts_reply(target) ||
        association->finish_send(*first,true).error()!=stale_send) return false;
    auto success=association->begin_send(target);
    if (!success || !association->finish_send(*success,true) || !association->accepts_reply(target)) return false;
    auto again=association->begin_send(target);
    if (!again || !association->accepts_reply(target) || !association->finish_send(*again,false) ||
        !association->accepts_reply(target)) return false;
    auto pending=association->begin_send(other);
    if (!pending || association->accepts_reply(other)) return false;
    for (std::uint16_t port=100;port<162;++port) {
        auto item=target; item.port=port;
        auto token=association->begin_send(item);
        if (!token || !association->finish_send(*token,true)) return false;
    }
    auto overflow=target; overflow.port=200;
    auto replacement=association->begin_send(overflow);
    if (!replacement || !association->accepts_reply(target) || association->accepts_reply(overflow) ||
        association->begin_send(overflow).error()!=send_in_progress || association->begin_send(target).error()!=send_in_progress ||
        !association->finish_send(*replacement,false) || !association->accepts_reply(target) || association->accepts_reply(overflow)) return false;
    auto retry=association->begin_send(overflow);
    if (!retry || !association->finish_send(*retry,true) || association->accepts_reply(target) ||
        !association->accepts_reply(overflow)) return false;
    auto refreshed=target; refreshed.port=100;
    auto next_oldest=target; next_oldest.port=101;
    auto refresh=association->begin_send(refreshed);
    auto another=target; another.port=201;
    if (!refresh || !association->finish_send(*refresh,true)) return false;
    auto second_replacement=association->begin_send(another);
    if (!second_replacement || !association->finish_send(*second_replacement,true) ||
        !association->accepts_reply(refreshed) || association->accepts_reply(next_oldest) ||
        !association->accepts_reply(another) || !association->finish_send(*pending,false)) return false;
    auto full=s::UdpAssociation::create({4,{127,0,0,1},1},{4,{},0}, codec);
    if (!full) return false;
    for (std::uint16_t port=100;port<164;++port) {
        auto item=target; item.port=port;
        if (!full->begin_send(item)) return false;
    }
    if (full->begin_send(overflow).error()!=target_capacity) return false;
    auto separate=s::UdpAssociation::create({4,{127,0,0,1},1},{4,{},0}, codec);
    if (!separate) return false;
    auto one=separate->begin_send(target), two=separate->begin_send(other);
    if (!one || !two || !separate->finish_send(*one,false) || !separate->finish_send(*two,true) ||
        separate->accepts_reply(target) || !separate->accepts_reply(other)) return false;
    auto in_flight=association->begin_send(overflow);
    if (!in_flight) return false;
    association->close();
    return !association->accepts_reply(target) && association->finish_send(*in_flight,true).error()==association_closed &&
        association->begin_send(target).error()==association_closed;
}

int main() {
    auto codec = relay::plugin::load_proxy_request("module:socks5");
    if (!codec || !request_tests(**codec) || !udp_tests(**codec) ||
        !udp_association_tests(**codec) || !udp_target_tests(**codec)) return 1;
    std::cout << "SOCKS5 plugin requests, datagrams and host association state passed\n";
}
