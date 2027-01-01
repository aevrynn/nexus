#pragma once

#include "wireguard_ip.hpp"

namespace {
    auto test_retries() -> void {
        SecretKey local;
        std::iota(local.writable().begin(), local.writable().end(), 0);
        auto owner = MultiPeerOutbound::create(wg_test::services(), std::move(local)).value();
        auto& peers = *owner;
        auto now = Clock::time_point{10s};
        auto wall = std::chrono::system_clock::now();
        std::vector<OutboundDatagram> out, duplicate;
        require(peers.poll_tx(now, wall, out) == Clock::time_point::max(), "no idle polling");
        for (std::uint8_t i = 1; i <= 4; ++i) {
            OutboundPeerSpec spec{.peer_public = wg_test::public_key(i * 32),
                .endpoint = {4, {127, 0, 0, 1}, 51820}, .allowed_ips = {{4, {10, 0, 0, i}, 32}}};
            require(peers.add_peer(std::move(spec), now).has_value(), "add peer");
        }
        require(peers.poll_tx(now, wall, out) && out.size() == 4, "prepare four independent sends");
        auto wake = peers.poll_tx(now, wall, duplicate);
        require(wake && *wake >= now + 5s && *wake <= now + 5333ms && duplicate.empty(), "bounded retry jitter");
        for (std::size_t i = 0; i < out.size(); ++i)
            require(peers.complete_send(out[i], i != 1, now), "complete mixed sends");
        auto stats = peers.stats();
        require(stats.tx_datagrams == 3 && stats.tx_failed == 1, "account for success and failure");
        auto later = now + 5333ms;
        require(peers.poll_tx(later, wall + 5333ms, out, 2) && out.size() == 2, "bounded retry");
        require(peers.poll_tx(later, wall + 5333ms, duplicate, 2) && duplicate.size() == 2 &&
                duplicate.front().peer != out.front().peer, "fair continuation");
        peers.close();
        require(!peers.complete_send(out.front(), true, later), "close discards late completions");
    }

    auto batch_fd(auto& socket) noexcept -> int {
        if constexpr (requires { { socket.native_handle() } -> std::same_as<int>; })
            if (net::datagram_detail::supports_sync_udp_batch()) return socket.native_handle();
        return -1;
    }

    auto expect_response(TestIpPort& receiver) -> void {
        auto replies = receiver.poll();
        require(replies.size() == 1 && message_type({replies[0].data, replies[0].length}) == MessageType::response,
                "valid initiation produced one response");
        receiver.complete();
    }

    auto exercise_gro(io::udp_socket& tx, io::udp_socket& rx, Bytes initiation) -> void {
        auto fd = batch_fd(rx);
        if (!net::datagram_detail::supports_udp_gro() || !platform::enable_udp_gro(fd)) return;
        // One unrelated datagram, one valid initiation, then a short final segment.
        TestIpPort receiver(tx.local_endpoint().port(), true);
        std::vector<std::uint8_t> burst(2 * initiation.size() + 7);
        std::ranges::copy(initiation, burst.begin() + initiation.size());
        platform::UdpGsoSender sender;
        auto sent = net::datagram_detail::send_udp_gso_sync(sender, batch_fd(tx), rx.local_endpoint(),
            burst, static_cast<std::uint16_t>(initiation.size()));
        require(sent && *sent == burst.size(), "send GSO burst or individual segments");
        std::vector<std::uint8_t> buffer(platform::kUdpGroBufferSize);
        std::size_t total = 0;
        auto peer = local_address(tx.local_endpoint().port());
        for (;;) {
            auto datagram = platform::recv_udp_gro(fd, buffer);
            require(datagram && !datagram->truncated, "receive complete GRO datagram");
            if (!datagram->has_packet) break;
            std::array<nx_ip_datagram, 3> batch{};
            std::size_t n = 0;
            auto visit = [&](Bytes bytes) {
                if (n == batch.size()) return false;
                batch[n++] = {peer, bytes.data(), bytes.size()};
                return true;
            };
            require(platform::split_udp_gro({datagram->data, datagram->received}, datagram->segment_size, visit) &&
                    !receiver.udp.receive(receiver.worker, batch.data(), n, now_ns), "dispatch independent GRO segments");
            total += n;
        }
        require(total == 3, "GRO boundaries and empty queue");
        expect_response(receiver);
    }

    auto exercise_plain(io::udp_socket& tx, io::udp_socket& rx, Bytes initiation) -> capy::task<> {
        TestIpPort receiver(tx.local_endpoint().port(), true);
        std::size_t capacity = receiver.udp.receive_capacity;
        std::vector<std::uint8_t> oversized(capacity + 1);
        for (auto packet : {Bytes(oversized), initiation}) {
            auto [ec, n] = co_await tx.send_to(capy::const_buffer(packet.data(), packet.size()), rx.local_endpoint());
            require(!ec && n == packet.size(), "send burst to receiver");
        }
        std::vector<std::uint8_t> buffer(2 * capacity);
        std::array<platform::UdpRecvSlot, 2> slots{};
        for (std::size_t i = 0; i < slots.size(); ++i) {
            slots[i].data = buffer.data() + i * capacity;
            slots[i].capacity = capacity;
        }
        require(platform::recv_udp_batch(batch_fd(rx), slots) == 2u && slots[0].truncated && !slots[1].truncated,
                "truncated datagram does not consume the following initiation");
        receiver.receive({slots[1].data, slots[1].received}, tx.local_endpoint().port());
        expect_response(receiver);
    }

    auto exercise(io::io_context& context, bool& done) -> capy::task<> {
        io::udp_socket rx(context), tx(context);
        auto bind_local = [](io::udp_socket& socket) {
            io::endpoint loopback(io::ipv4_address::loopback(), 0);
            require(!socket.open(loopback.address().family()) && !socket.bind(loopback), "bind loopback UDP");
        };
        bind_local(rx);
        bind_local(tx);
        TestIpPort port(rx.local_endpoint().port(), false, 4);
        auto output = port.poll();
        std::array<std::vector<std::uint8_t>, 4> sent;
        require(output.size() == sent.size() && port.udp.complete(port.worker, 1, 1, NX_TASK_OK, now_ns) < 0,
                "reject out-of-order UDP completion");
        for (std::size_t i = 0; i < output.size(); ++i) {
            auto const& item = output[i];
            require(item.peer.port == rx.local_endpoint().port() && item.length == initiation_size,
                    "one initiation for each resolved peer");
            sent[i].assign(item.data, item.data + item.length);
        }

        // An oversized second entry forces a short batch on POSIX. Windows uses async sends.
        sent[1].resize(65536);
        std::size_t first = 0;
        auto fd = batch_fd(rx);
        if (fd >= 0) {
            net::datagram_detail::SockAddrStorage address{};
            auto length = net::datagram_detail::endpoint_to_sockaddr(rx.local_endpoint(), address);
            std::array<platform::UdpSendSlot, 4> batch{};
            for (std::size_t i = 0; i < sent.size(); ++i) {
                auto& slot = batch[i];
                slot.peer = reinterpret_cast<decltype(slot.peer)>(&address);
                slot.peer_len = length;
                slot.data = sent[i].data();
                slot.size = sent[i].size();
            }
            auto prefix = platform::send_udp_batch(batch_fd(tx), batch);
            require(prefix == 1u, "only the committed prefix advances");
            first = *prefix;
            port.complete();
        }
        for (auto i = first; i < sent.size(); ++i) {
            auto [ec, n] = co_await tx.send_to(capy::const_buffer(sent[i].data(), sent[i].size()), rx.local_endpoint());
            auto success = !ec && n == sent[i].size();
            require(success == (i != 1), "only the oversized packet fails");
            port.complete(i, success ? NX_TASK_OK : NX_TASK_FAILED);
        }
        std::array<std::uint8_t, 512> buf{};
        for (auto i : {0, 2, 3}) {
            io::endpoint source;
            auto [ec, n] = co_await rx.recv_from(capy::mutable_buffer(buf.data(), buf.size()), source);
            require(!ec && std::ranges::equal(std::span(buf).first(n), sent[i]), "exactly once, in order");
        }
        if (fd >= 0) {
            std::array<platform::UdpRecvSlot, 1> slots{};
            slots[0].data = buf.data();
            slots[0].capacity = buf.size();
            require(platform::recv_udp_batch(fd, slots) == 0u, "no duplicate packet");
            exercise_gro(tx, rx, sent[0]);
            io::udp_socket plain(context);
            bind_local(plain);
            co_await exercise_plain(tx, plain, sent[0]);
        }
        done = true;
    }
}
