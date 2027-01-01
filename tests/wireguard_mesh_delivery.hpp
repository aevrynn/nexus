#pragma once

namespace {
    struct RelayCapture {
        std::vector<std::uint8_t>& output;
        bool allows(EndpointAddress const&) const noexcept { return false; }
        auto send(EndpointAddress, Bytes) -> wg_test::Sent {
            return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
        }
        auto send_relay(this RelayCapture& self, PeerHandle, Bytes wire) -> wg_test::Sent {
            self.output.assign_range(wire);
            return {};
        }
        auto receive(std::span<std::uint8_t>) -> wg_test::Received { return std::nullopt; }
    };

    auto mesh_delivery_fifo() -> bool {
        using Mesh = UdpPort<RelayCapture, 2, 2, 256, 4>;
        auto now = Clock::time_point(10s);
        auto wall = std::chrono::system_clock::now();
        std::vector<std::uint8_t> outbound, inbound;
        auto make = [](unsigned first, auto& output) {
            SecretKey key;
            std::iota(key.writable().begin(), key.writable().end(), static_cast<std::uint8_t>(first));
            return Mesh::create(wg_test::services(), std::move(key), {}, RelayCapture{output});
        };
        auto source = make(0, outbound), destination = make(32, inbound);
        if (!source || !destination) return false;
        auto& a = **source;
        auto& b = **destination;
        if (!a.open(now) || !b.open(now)) return false;
        auto sender = public_key(0), receiver = public_key(32);
        auto to = a.add_peer({.peer_public = receiver, .allowed_ips = {prefix(1)}, .mtu = 128, .relay_only = true});
        auto from = b.add_peer({.peer_public = sender, .allowed_ips = {prefix(9)}, .mtu = 128, .relay_only = true});
        if (!to || !from || !a.assign_route(*to, prefix(1)) || !b.assign_route(*from, prefix(9))) return false;
        if (!a.request_handshake(*to, now) || !a.poll(now, wall) || message_type(outbound) != MessageType::initiation ||
            !b.receive_relay(sender, outbound, now) || !b.poll(now, wall) || message_type(inbound) != MessageType::response ||
            !a.receive_relay(receiver, inbound, now)) return false;
        auto emit = [&](std::uint8_t marker) {
            auto payload = packet(1);
            payload.back() = marker;
            outbound.clear();
            return a.enqueue_ip(payload, now) && a.poll(now, wall) && message_type(outbound) == MessageType::transport &&
                b.receive_relay(sender, outbound, now);
        };
        std::uint64_t serial{}, epoch{};
        auto consume = [&](std::uint8_t marker) {
            bool valid = false;
            return b.consume_packet([&](auto const& item) noexcept {
                valid = b.valid_output(item) && item.peer == *from && item.bytes.size() == packet(1).size() &&
                    item.bytes.back() == marker && item.serial > serial;
                serial = item.serial;
                epoch = item.policy_epoch;
            }) && valid;
        };
        // A full queue leaves the next relay packet unprocessed. Retry it
        // after freeing the oldest slot and verify FIFO order through wrap.
        if (!emit(1) || !emit(2) || b.delivery_packets() != 2 || b.delivery_bytes() != 48 ||
            !emit(3) || b.delivery_packets() != 2 || !consume(1) || !b.receive_relay(sender, outbound, now) ||
            !consume(2) || !consume(3) || b.delivery_bytes()) return false;
        // A policy change invalidates both pending entries before reuse.
        if (!emit(4) || !emit(5) || !b.assign_route(*from, prefix(8)) || b.delivery_packets() ||
            b.valid_output(*from, epoch) || consume(4)) return false;
        if (!emit(6) || !consume(6) || !emit(7) || !b.erase_peer(*from) ||
            b.delivery_packets() || b.delivery_bytes() || b.valid_output(*from, epoch)) return false;
        a.stop();
        b.stop();
        return a.drained() && b.drained();
    }
}
