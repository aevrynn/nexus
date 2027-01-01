#pragma once

namespace ss_test {
    namespace flow = net::udp_flow;
    auto send_to(int fd, sockaddr_in const& address, std::span<std::uint8_t const> data, auto&& require) -> void {
        auto sent = ::sendto(fd, data.data(), data.size(), MSG_DONTWAIT,
            reinterpret_cast<sockaddr const*>(&address), sizeof(address));
        require(sent == static_cast<ssize_t>(data.size()), "loopback sendto");
    }

    auto check_drain(int fd, sockaddr_in const& address, auto&& require) -> void {
        for (std::uint8_t n = 0; n < 33; ++n) send_to(fd, address, Bytes(n == 7 ? 4096 : n, n), require);
        using Drainer = flow::detail::ReadyDatagramDrainer;
        std::stop_source cancel;
        unsigned count = 0;
        auto receive = [&](std::span<std::uint8_t const> payload, flow::UdpPeer peer) {
            require(peer.family == 4 && peer.port == ntohs(address.sin_port), "batch source");
            require(payload.size() == (count == 7 ? 4096 : count) &&
                std::ranges::all_of(payload, [&](auto b) { return b == count; }), "batch payload");
            ++count;
        };
#ifdef __linux__
        constexpr unsigned budget = 32;
#else
        constexpr unsigned budget = 16;
#endif
        require(Drainer::drain(fd, cancel, receive) && count == budget, "bounded first drain");
        cancel.request_stop();
        require(Drainer::drain(fd, cancel, receive) && count == budget, "canceled task leaves queue intact");
        std::stop_source next;
        for (unsigned i = 0; i < 3; ++i) require(Drainer::drain(fd, next, receive), "drain and would-block");
        require(count == 33, "successor drains exactly once");

        // Reentrant drains cannot overwrite a live packet. Idle listeners share
        // scratch storage again after their callbacks have returned.
        std::uintptr_t nested_storage=0;
        send_to(fd,address,Bytes(4096,0x31), require);
        auto outer = [&](std::span<std::uint8_t const> first,flow::UdpPeer) {
            send_to(fd,address,Bytes(4096,0x42), require);
            require(Drainer::drain(fd,next,[&](std::span<std::uint8_t const> second,flow::UdpPeer) {
                require(second.size()==4096 && second.front()==0x42 && second.data()!=first.data(),"nested drain isolated");
                nested_storage=reinterpret_cast<std::uintptr_t>(second.data());
            }),"nested drain");
            require(first.size()==4096 && first.front()==0x31 && first.back()==0x31,"outer packet retained");
        };
        require(Drainer::drain(fd,next,outer) && nested_storage,"nested callback executed");
        send_to(fd,address,Bytes(16384,0x53), require);
        bool reused=false;
        require(Drainer::drain(fd,next,[&](std::span<std::uint8_t const> payload,flow::UdpPeer) {
            reused=payload.size()==16384 && payload.back()==0x53 &&
                reinterpret_cast<std::uintptr_t>(payload.data())==nested_storage;
        }) && reused,"subsequent drain reuses returned storage");
    }

    auto check_relay(int fd, flow::UdpPeer target, auto&& require) -> void {
        flow::UdpRelay relay(1, 1);
        std::array<std::uint8_t, 8> id{8};
        auto key = flow::udp_detail::id_to_u64(id);
        Bytes original{0x31, 0x41, 0x59};
        require(relay.send(id, target, original).has_value(), "relay sends request");
        sockaddr_in back{};
        socklen_t size = sizeof(back);
        flow::UdpRelay::ReceiveBuffer buffer;
        require(::recvfrom(fd, buffer.data(), buffer.size(), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&back), &size) == 3,
            "backend receives request");
        send_to(fd, back, original, require);
        auto owned = relay.poll_session(key);
        require(owned && *owned && (**owned).payload == original, "owned session reply");
        Bytes large(16384, 0xa6);
        send_to(fd, back, large, require);
        auto borrowed = relay.poll_into(buffer);
        require(borrowed && *borrowed && (**borrowed).payload.data() == buffer.data() &&
            std::ranges::equal((**borrowed).payload, large), "round-robin borrowed reply");
        send_to(fd, back, {}, require);
        auto empty = relay.poll_into(buffer, key);
        require(empty && *empty && (**empty).payload.empty() && (**owned).payload == original, "empty UDP reply");
        auto idle = relay.poll_into(buffer, key);
        require(idle && !*idle, "no packet on idle socket");
    }

}
