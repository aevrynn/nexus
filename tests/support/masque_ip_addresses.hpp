#pragma once

namespace {
    auto check_address_replacement() -> bool {
        using namespace relay;
        auto send = +[](void*, std::span<std::uint8_t const>) { return true; };
        L3Mux mux(L3Endpoint{}, send, nullptr);
        constexpr std::array addresses{
            nx_ip_prefix{{4,{10,10,0,2}},32},
            nx_ip_prefix{{6,{0xfd,0x10,0,0,0,0,0,0,0,0,0,0,0,0,0,2}},128},
        };
        std::uint64_t epoch = 0;
        m::PacketPort port(nullptr, {}, {}, 7, 0);
        auto* host = port.api();
        auto publish = [&](std::uint64_t revision, std::span<nx_ip_prefix const> subnets) {
            nx_ip_network snapshot{.revision = revision, .mtu = 1280,
                .flags = subnets.empty() ? NX_IP_WITHDRAWN : 0u,
                .addresses = subnets.data(), .address_count = subnets.size()};
            return !host->publish(host->context, 7, &snapshot) && port.network.apply(mux, epoch);
        };
        if (!publish(1, addresses) || !mux.endpoint().has_v4 || !mux.endpoint().has_v6 ||
            mux.endpoint().local_v4[3] != 2 || mux.endpoint().local_v6[15] != 2) return false;
        auto endpoint = io::endpoint(io::ipv4_address::loopback(), 80);
        auto tcp = mux.open_tcp(endpoint, 1, 0);
        auto udp = mux.open_udp();
        if (!tcp || !udp || publish(1, addresses) || port.network.apply(mux, epoch) ||
            tcp->state != L3Mux::TcpFlow::State::syn_sent || udp->closed) return false;
        constexpr std::array<std::uint8_t,4> data{0x45,1,2,3};
        nx_ip_packet packet{data.data(),data.size(),4};
        if (host->emit_ip(host->context, 7, 1, &packet, 1) != 1 ||
            !publish(2, std::span(addresses).first(1)) || port.receive() ||
            host->emit_ip(host->context, 7, 1, &packet, 1) || host->emit_ip(host->context, 8, 2, &packet, 1) ||
            !mux.endpoint().has_v4 || mux.endpoint().has_v6 ||
            tcp->state != L3Mux::TcpFlow::State::closed || !udp->closed || mux.active()) return false;
        udp = mux.open_udp();
        if (!udp || mux.send_udp(*udp, true, std::to_array(addresses[1].address.bytes), 53, {})) return false;
        if (!publish(3, {}) || !udp->closed || mux.endpoint().has_v4 || mux.endpoint().has_v6 ||
            mux.open_tcp(endpoint, 2, 0)) return false;
        if (!publish(4, addresses) || !mux.endpoint().has_v4 || !mux.endpoint().has_v6) return false;
        tcp = mux.open_tcp(endpoint, 3, 0);
        return tcp && publish(6, addresses) && tcp->state == L3Mux::TcpFlow::State::closed;
    }
}
