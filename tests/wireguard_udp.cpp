#include "../include/nexus/protocol_ip.h"
#include "../include/nexus/protocol_wireguard.h"
import std;
import capy;
import corosio;
import relay.plugin_keys;
import net.udp_socket;
import net.datagram_driver;
import platform.udp_batch;
import packet;
import relay.module_loader;
import encoding.base64;
import relay.l3_mux;
import tcp.send;
import tcp.receive;
import plugin.wireguard.packet;
import plugin.wireguard.crypto;
import plugin.wireguard.session;
import plugin.wireguard.endpoint;
import plugin.wireguard.multi_peer_outbound;
import plugin.wireguard.registry;
import plugin.wireguard.routing;

#include "support/wireguard.hpp"

namespace {
    using namespace wireguard;
    namespace io = corosio;
    using namespace std::chrono_literals;

    auto require(bool ok, std::string_view message) -> void {
        if (!ok) { std::cerr << message << '\n'; std::exit(1); }
    }

    auto test_blocked_tcp() -> void {
        unsigned attempts = 0;
        auto send = [](void* ctx, std::span<std::uint8_t const>) {
            auto n = ++*static_cast<unsigned*>(ctx);
            return n == 1 || n >= 4; // accept SYN, refuse the first two data attempts
        };
        relay::L3Mux mux({}, send, &attempts);
        auto flow = mux.open_tcp(io::endpoint(io::ipv4_address::loopback(), 443), 9, 100);
        require(flow && attempts == 1, "TCP open");
        flow->send.emplace(tcp::TimedSend::create(10, 65536).value());
        flow->recv.emplace(tcp::ReceiveBuffer::create(100, 65536).value());
        flow->state = relay::L3Mux::TcpFlow::State::established;
        std::array<std::uint8_t, 64> payload{};
        require(flow->send->enqueue(payload).has_value(), "queue TCP payload");
        mux.flush_tx(*flow, 100);
        require(!flow->send->in_flight() && mux.next_tick_ms(100) == 101, "blocked first segment");
        mux.tick(100);
        require(attempts == 2, "no busy retry");
        mux.tick(101);
        require(attempts == 3 && mux.next_tick_ms(101) == 103, "retry backs off");
        mux.tick(103);
        require(attempts == 4 && flow->send->in_flight() == payload.size() &&
                mux.next_tick_ms(103) == flow->send->deadline(), "resume without a peer ACK");
        mux.tick(104);
        require(attempts == 4, "no duplicate while waiting for ACK");
        require(flow->send->acknowledge(74, 105) && !mux.next_tick_ms(105), "idle after ACK");
    }

    auto test_tcp_batch(bool ipv6) -> void {
        using Mux = relay::L3Mux;
        using View = Mux::PacketView;
        struct Sink {
            bool v6;
            unsigned batches = 0, singles = 0;
            std::uint32_t next = 0;
            std::vector<std::uint8_t> received;
            auto append(View wire) -> void {
                auto check = [&](auto const& packet) {
                    require(packet.sequence == next && packet.flags == 0x18, "TCP batch sequence and flags");
                    received.append_range(packet.payload);
                    next += static_cast<std::uint32_t>(packet.payload.size());
                };
                if (v6) check(packet::parse_tcp6(wire).value());
                else check(packet::parse_tcp4(wire).value());
            }
        } sink{.v6 = ipv6};
        auto single = [](void* ctx, View wire) {
            auto& sink = *static_cast<Sink*>(ctx);
            if (sink.singles++) sink.append(wire); // First packet is SYN.
            return true;
        };
        auto batch = [](void* ctx, std::span<View const> packets) -> std::size_t {
            auto& sink = *static_cast<Sink*>(ctx);
            require(packets.size() > 1 && packets.size() <= Mux::send_batch_limit, "bounded multi-packet submit");
            ++sink.batches;
            if (sink.batches == 1) return 0;
            auto accepted = sink.batches == 2 ? std::size_t{1} : sink.batches == 5 ? std::size_t{2} : packets.size();
            for (auto wire : packets.first(accepted)) sink.append(wire);
            return accepted;
        };
        relay::L3Endpoint local{};
        local.has_v6 = true;
        local.local_v6[0] = 0xfd;
        local.local_v6.back() = 1;
        Mux mux(local, single, &sink);
        mux.set_batch_sender(batch);
        auto peer = ipv6 ? io::endpoint(io::ipv6_address::loopback(), 443)
                         : io::endpoint(io::ipv4_address::loopback(), 443);
        auto flow = mux.open_tcp(peer, 9, 100);
        require(flow && sink.singles == 1 && !sink.batches, "SYN takes individual send path");
        flow->send.emplace(tcp::TimedSend::create(0xffffe000u, 8192).value());
        flow->recv.emplace(tcp::ReceiveBuffer::create(100, 65536).value());
        flow->state = Mux::TcpFlow::State::established;
        flow->peer_mss = 536;
        // Place the first segment across both the ring and sequence number wrap.
        std::vector<std::uint8_t> prefix(8100);
        require(flow->send->enqueue(prefix) && flow->send->sent(prefix.size(), 100) &&
                flow->send->acknowledge(flow->send->next(), 101), "prime circular send buffer");
        sink.next = flow->send->next();
        std::vector<std::uint8_t> payload(7200);
        for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i % 251);
        require(flow->send->enqueue(payload).has_value(), "enqueue batch");
        mux.flush_tx(*flow, 102);
        require(sink.batches == 1 && !flow->send->in_flight() && mux.next_tick_ms(102) == 103,
                "zero acceptance arms retry without advancing");
        mux.flush_tx(*flow, 102);
        require(sink.batches == 1, "more application writes cannot bypass backpressure");
        mux.tick(103);
        require(sink.batches == 2 && flow->send->in_flight() == 536 && mux.next_tick_ms(103) == 104,
                "only accepted prefix advances send window");
        mux.tick(104);
        require(sink.batches == 4 && sink.received == payload && flow->send->in_flight() == payload.size(),
                "retry resumes exact suffix across several windows");
        require(flow->send->acknowledge(sink.next, 105).has_value(), "acknowledge accepted bytes");
        require(flow->send->enqueue(View(payload).first(1)).has_value(), "queue lone byte");
        mux.flush_tx(*flow, 106);
        require(sink.singles == 2 && sink.batches == 4, "single packet never waits for batch formation");
        require(flow->send->acknowledge(sink.next, 107).has_value(), "acknowledge single byte");
        // A short peer window permits two full segments and an odd tail.
        // The first cumulative ACK must still sample RTT at one MSS.
        auto const start = sink.next;
        flow->peer_window = 2 * flow->peer_mss + 17;
        sink.received.clear();
        require(flow->send->enqueue(payload).has_value(), "queue a window-limited batch");
        mux.flush_tx(*flow, 108);
        require(flow->send->in_flight() == 2u * flow->peer_mss && sink.batches == 5 &&
                sink.received.size() == flow->send->in_flight() && mux.next_tick_ms(108) == 109,
                "short acceptance commits full segments without counting the unaccepted tail");
        mux.tick(109);
        require(flow->send->in_flight() == flow->peer_window && sink.singles == 3 &&
                std::ranges::equal(sink.received, View(payload).first(flow->peer_window)),
                "window-limited tail retries as an immediate single packet");
        auto srtt = flow->send->srtt_ms().value();
        require(flow->send->acknowledge(start + flow->peer_mss, 208) &&
                flow->send->srtt_ms() == (7 * srtt + 100) / 8, "RTT checkpoint remains at first segment");
        flow->peer_window = 65535;
        mux.flush_tx(*flow, 209);
        require(sink.received == payload && flow->send->acknowledge(sink.next, 210),
                "remaining bytes resume exactly after a short tail");
        mux.set_batch_sender([](void*, std::span<View const> packets) { return packets.size() + 1; });
        require(flow->send->enqueue(payload).has_value(), "queue invalid batch result");
        mux.flush_tx(*flow, 211);
        require(flow->state == Mux::TcpFlow::State::closed && !flow->send->in_flight(),
                "oversized acceptance count cannot commit or replay payload");
    }

    auto test_lost_ack() -> void {
        struct Sink { bool full = false; std::uint32_t ack = 0; } sink;
        auto send = [](void* ctx, std::span<std::uint8_t const> bytes) {
            auto& target = *static_cast<Sink*>(ctx);
            if (target.full) return false;
            target.ack = packet::parse_tcp4(bytes).value().acknowledgement;
            return true;
        };
        relay::L3Mux mux({}, send, &sink);
        auto flow = mux.open_tcp(io::endpoint(io::ipv4_address::loopback(), 443), 9, 100);
        packet::Tcp4View segment{{127, 0, 0, 1}, mux.endpoint().local_v4, 443, flow->local_port,
                                 99, 10, 0x12, 65535, 0, {}, {}};
        mux.on_ip_packet(packet::make_tcp4(segment).value(), 101);
        require(sink.ack == 100, "SYN-ACK accepted");
        sink.full = true;
        std::array<std::uint8_t, 128> data{};
        segment.flags = 0x18;
        segment.sequence = 100;
        segment.payload = data;
        auto bytes = packet::make_tcp4(segment).value();
        mux.on_ip_packet(bytes, 102);
        require(sink.ack == 100 && mux.next_tick_ms(102) == 103, "ACK blocked by queue");
        require(flow->recv->read(data) == data.size(), "read before ACK retry");
        sink.full = false;
        mux.tick(103);
        require(sink.ack == 228 && !mux.next_tick_ms(103), "deferred ACK sent");
        sink.ack = 0;
        mux.on_ip_packet(bytes, 104);
        require(sink.ack == 228 && !flow->recv->read(data), "ACK old retransmit without redelivery");
    }

    auto test_tcp_options(bool ipv6, bool negotiated, bool scale) -> void {
        using Bytes = std::vector<std::uint8_t>;
        using View = std::span<std::uint8_t const>;
        Bytes sent;
        auto send = [](void* ctx, View packet) {
            static_cast<Bytes*>(ctx)->assign(packet.begin(), packet.end());
            return true;
        };
        relay::L3Endpoint local{};
        local.has_v6 = true;
        local.local_v6[0] = 0xfd;
        local.local_v6.back() = 1;
        local.mtu = 1280;
        relay::L3Mux mux(local, send, &sent);
        auto peer = ipv6 ? io::endpoint(io::ipv6_address::loopback(), 443)
                         : io::endpoint(io::ipv4_address::loopback(), 443);
        std::uint64_t now = 100;
        auto flow = mux.open_tcp(peer, 9, now);
        require(flow && !sent.empty(), "active TCP SYN");
        auto options = [&]() -> View {
            return ipv6 ? packet::parse_tcp6(sent).value().options : packet::parse_tcp4(sent).value().options;
        };
        auto ack = [&]() {
            return ipv6 ? packet::parse_tcp6(sent).value().acknowledgement
                        : packet::parse_tcp4(sent).value().acknowledgement;
        };
        auto window = [&]() {
            return ipv6 ? packet::parse_tcp6(sent).value().window : packet::parse_tcp4(sent).value().window;
        };
        auto syn = packet::parse_tcp_syn_options(options());
        require(syn && syn->sack_permitted && syn->mss == (ipv6 ? 1220 : 1240) &&
                syn->window_scale == 2 && window() == 65535, "unscaled SYN advertises MSS, SACK and WS");
        using Mode = relay::L3Mux::ReceiveMode;
        auto inject = [&](std::uint32_t seq, std::uint16_t flags, View opts, View payload, Mode mode = Mode::immediate) {
            auto segment = ipv6
                ? packet::make_tcp6({io::ipv6_address::loopback().to_bytes(), local.local_v6, 443,
                    flow->local_port, seq, 10, flags, 65535, 0, opts, payload})
                : packet::make_tcp4({{127, 0, 0, 1}, local.local_v4, 443,
                    flow->local_port, seq, 10, flags, 65535, 0, opts, payload});
            sent.clear();
            mux.on_ip_packet(segment.value(), ++now, mode);
        };
        std::array<std::uint8_t, 12> reply{2, 4, 5, 180, 4, 2, 1, 1, 1, 3, 3, 0};
        if (!negotiated) reply[4] = reply[5] = 1;
        if (!ipv6) reply[11] = 15;
        inject(99, 0x12, View(reply).first(scale ? 12 : 8), {});
        require(ack() == 100 && options().empty(), "SYN options do not leak into ACKs");
        require(flow->peer_window == 65535 && window() == (scale ? 16384 : 65535),
                "SYN-ACK is unscaled, first ACK uses negotiated local shift");
        std::array<std::uint8_t, 12> data{};
        inject(104, 0x18, {}, View(data).first(4));
        require(flow->peer_window == (65535u << (scale && !ipv6 ? 14 : 0)), "independent bounded peer shift");
        std::array<std::uint8_t, 12> first{1, 1, 5, 10, 0, 0, 0, 104, 0, 0, 0, 108};
        require(ack() == 100 && std::ranges::equal(options(), negotiated ? View(first) : View{}),
                "SACK only if negotiated");
        inject(112, 0x18, {}, View(data).first(4));
        std::array<std::uint8_t, 20> both{1, 1, 5, 18, 0, 0, 0, 112, 0, 0, 0, 116, 0, 0, 0, 104, 0, 0, 0, 108};
        require(ack() == 100 && std::ranges::equal(options(), negotiated ? View(both) : View{}),
                "newest interval first");
        inject(113, 0x18, {}, View(data).first(2));
        std::array<std::uint8_t, 28> duplicate{1, 1, 5, 26, 0, 0, 0, 113, 0, 0, 0, 115,
            0, 0, 0, 112, 0, 0, 0, 116, 0, 0, 0, 104, 0, 0, 0, 108};
        require(ack() == 100 && std::ranges::equal(options(), negotiated ? View(duplicate) : View{}),
                "D-SACK precedes its containing interval");
        Bytes full(flow->peer_mss);
        require(flow->send->enqueue(full).has_value(), "queue full segment");
        mux.flush_tx(*flow, ++now);
        require(sent.size() == local.mtu && options().empty(), "no SACK overflow on a full MTU");
        inject(100, 0x18, {}, data);
        require(ack() == 116 && std::ranges::equal(options(), negotiated ? View(first) : View{}),
                "gap fill reports the overlapping range below the cumulative ACK");
        std::array<std::uint8_t, 16> drained{};
        require(flow->recv->read(drained) == drained.size(), "drain once");
        inject(104, 0x18, {}, View(data).first(4));
        require(ack() == 116 && std::ranges::equal(options(), negotiated ? View(first) : View{}) &&
                flow->recv->ready() == 0, "D-SACK after reading without redelivery");
        inject(116, 0x18, {}, View(data).first(4));
        require(ack() == 120 && options().empty(), "no stale D-SACK on a later segment");
        inject(120, 0x10, {}, data, Mode::batched);
        require(sent.empty() && mux.next_tick_ms(now) == now, "first in-order ACK waits only for batch end");
        inject(132, 0x10, {}, data, Mode::batched);
        require(ack() == 144 && !flow->ack_pending, "paired in-order ACK");
        inject(144, 0x10, {}, data, Mode::batched);
        require(sent.empty(), "odd final segment pending");
        mux.tick(now);
        require(ack() == 156 && !flow->ack_pending, "same-tick batch flush");
        sent.clear();
        std::array<std::uint8_t, 40> read{};
        require(flow->recv->read(read) == read.size(), "drain contiguous data");
        mux.on_rx_read(*flow, now, read.size());
        require(sent.empty(), "a small read does not advertise the full window a second time");
        inject(156, 0x10, {}, data, Mode::batched);
        inject(180, 0x10, {}, data, Mode::batched);
        require(ack() == 168 && !flow->ack_pending && (options().size() == (negotiated ? 12u : 0u)),
                "gap prompts immediate feedback");
        inject(168, 0x10, {}, data, Mode::batched);
        require(ack() == 192 && !flow->ack_pending && options().empty(), "immediate gap-fill ACK");
        inject(192, 0x11, {}, data, Mode::batched);
        require(ack() == 205 && window() == 0 && !flow->ack_pending, "FIN is acknowledged immediately");
    }

    auto test_receive_growth() -> void {
        std::uint16_t window = 0;
        auto send = [](void* ctx, std::span<std::uint8_t const> pkt) {
            *static_cast<std::uint16_t*>(ctx) = packet::parse_tcp4(pkt).value().window;
            return true;
        };
        relay::L3Mux mux({}, send, &window);
        auto open = [&](bool scale) {
            auto flow = mux.open_tcp(io::endpoint(io::ipv4_address::loopback(), 443), 9, 10);
            std::array<std::uint8_t, 4> opts{1, 3, 3, 0};
            mux.on_ip_packet(packet::make_tcp4({{127, 0, 0, 1}, mux.endpoint().local_v4, 443, flow->local_port,
                99, 10, 0x12, 4096, 0, std::span(opts).first(scale ? 4 : 0), {}}).value(), 11);
            return flow;
        };
        constexpr std::size_t initial = 64 * 1024;
        std::vector<std::uint8_t> bytes(initial);
        auto drain = [&](auto& flow, std::size_t n, std::uint64_t now) {
            auto& recv = *flow->recv;
            require(recv.insert(recv.next(), std::span(bytes).first(n)).accepted == n && recv.read(bytes) == n,
                    "ordered read");
            mux.on_rx_read(*flow, now, n);
        };
        auto plain = open(false);
        drain(plain, initial, 12);
        require(plain->recv->capacity() == initial, "a peer without window scale keeps the original ring");
        auto fast = open(true);
        drain(fast, initial / 2, 12);
        drain(fast, initial / 2, 1012);
        require(fast->recv->capacity() == initial, "slow reads do not accumulate");
        drain(fast, initial / 2, 1013);
        require(fast->recv->capacity() == 2 * initial && window == 32768, "advertise a larger drained ring");
        drain(fast, initial, 1014);
        drain(fast, initial, 1015);
        require(fast->recv->capacity() == 4 * initial && window == 65535, "scaled window saturates without wrap");
        for (unsigned i = 0; i < 125; ++i) {
            auto f = open(true);
            drain(f, initial, 12);
        }
        auto waiting = open(true);
        drain(waiting, initial, 12);
        require(waiting->recv->capacity() == initial, "growth stays within the shared budget");
        mux.close_tcp(*fast);
        drain(waiting, initial, 13);
        require(waiting->recv->capacity() == 2 * initial, "close returns growth budget");
        drain(waiting, initial, 14);
        drain(waiting, initial, 15);
        require(waiting->recv->capacity() == 4 * initial, "both growth steps are reclaimed");
        mux.reset_flows();
        auto fresh = open(true);
        drain(fresh, initial, 12);
        require(fresh->recv->capacity() == 2 * initial, "reset returns growth budget");
        auto interrupted = open(true);
        drain(interrupted, initial / 2, 12);
        auto duplicate = packet::make_tcp4({{127, 0, 0, 1}, mux.endpoint().local_v4, 443, interrupted->local_port,
            100, 10, 0x18, 4096, 0, {}, std::span(bytes).first(8)}).value();
        mux.on_ip_packet(duplicate, 13);
        auto resume = 13 + interrupted->send->rto();
        drain(interrupted, initial, resume - 1);
        require(interrupted->recv->capacity() == initial && !mux.next_tick_ms(13),
                "pressure suppresses growth without delaying reads or arming a timer");
        drain(interrupted, initial, resume);
        require(interrupted->recv->capacity() == 2 * initial, "a clean window can grow again after recovery");
    }

}

#include "support/wireguard_multi_peer.hpp"
#include "support/wireguard_udp.hpp"

namespace {
    auto test_completed_storage() -> void {
        TestIpPort sender(51820, false), receiver(40000, true);
        auto large = udp_packet<4>({10, 0, 0, 2}, {10, 0, 0, 1}, 2000, 8080, std::string(1327, 'x'));
        auto small = udp_packet<4>({10, 0, 0, 2}, {10, 0, 0, 1}, 2000, 8080, "a");
        auto enqueue = [&](Bytes bytes) {
            nx_ip_packet item{bytes.data(), bytes.size(), 4};
            return sender.api.send_ip(sender.worker, sender.revision, &item, 1, now_ns) == 1;
        };
        require(enqueue(large), "stage large packet");
        send_wire(sender, receiver, 40000, MessageType::initiation);
        send_wire(receiver, sender, 51820, MessageType::response);
        auto output = sender.poll();
        require(output.size() == 1 && output[0].length == Session::wire_size(large.size(), 1420),
                "large packet padding");
        auto storage = reinterpret_cast<std::uintptr_t>(output[0].data);
        Bytes wire{output[0].data, output[0].length};
        auto tagged = std::vector<std::uint8_t>(wire.begin(), wire.end());
        tagged[1] = 11;
        receiver.receive(tagged, 40000);
        require(receiver.poll().empty() && !receiver.accepted, "standard peer ignores tagged transport");
        receiver.receive(wire, 40000);
        sender.complete();
        require(enqueue(small), "stage small packet");
        output = sender.poll();
        require(output.size() == 1 && reinterpret_cast<std::uintptr_t>(output[0].data) == storage &&
                output[0].length == Session::wire_size(small.size(), 1420), "reuse completed storage with fresh length");
        wire = {output[0].data, output[0].length};
        auto copy = std::vector<std::uint8_t>(wire.begin(), wire.end());
        require(enqueue(large) && std::ranges::equal(wire, copy), "pending UDP output stays pinned");
        receiver.receive(wire, 40000);
        sender.complete();
        require(receiver.poll().empty() && receiver.poll().empty() && receiver.accepted == 2 &&
                std::ranges::equal(std::span(receiver.payloads[0]).first(receiver.lengths[0]), large) &&
                std::ranges::equal(std::span(receiver.payloads[1]).first(receiver.lengths[1]), small),
                "recycled storage preserves both packet boundaries");
    }

    auto test_reserved_input() -> void {
        TestIpPort sender(51820, false);
        auto now = time_point(now_ns);
        SecretKey key;
        std::iota(key.writable().begin(), key.writable().end(), 32);
        auto owner = MultiPeerOutbound::create(wg_test::services(), std::move(key)).value();
        constexpr std::array<std::uint8_t, 3> tag{1, 2, 3};
        auto reserved = ReservedProfile::create(Provider::warp, tag).value();
        EndpointAddress source{4, {127, 0, 0, 1}, 40000};
        auto peer = owner->add_peer({.peer_public = wg_test::public_key(0), .endpoint = source,
            .allowed_ips = {{4, {10, 0, 0, 2}, 32}}, .reserved = reserved, .on_demand = true}, now);
        require(peer.has_value(), "configure peer-specific reserved bytes");
        auto packet = udp_packet<4>({10, 0, 0, 2}, {10, 0, 0, 1}, 2000, 8080, std::string(1100, 'r'));
        nx_ip_packet item{packet.data(), packet.size(), 4};
        require(sender.api.send_ip(sender.worker, sender.revision, &item, 1, now_ns) == 1, "stage WARP packet");
        auto transfer = [&](MessageType type) {
            auto output = sender.poll();
            require(output.size() == 1, "one WARP packet");
            std::vector<std::uint8_t> input(output[0].data, output[0].data + output[0].length);
            require(message_type(input) == type && reserved.apply(input) && !message_type(input),
                    "only the peer-aware path accepts nonzero reserved bytes");
            auto snapshot = input;
            require(!owner->receive_udp(std::span(input).first(12), source, now).value_or(true) &&
                    owner->receive_udp(input, source, now).value_or(false) && input == snapshot,
                    "canonicalize control or borrow transport without writing the input");
            sender.complete();
        };
        transfer(MessageType::initiation);
        std::vector<OutboundDatagram> response;
        require(owner->poll_tx(now, time_point<std::chrono::system_clock>(wall_ns), response) && response.size() == 1 &&
                std::ranges::equal(std::span(response[0].bytes).subspan(1, 3), tag) &&
                reserved.restore(response[0].bytes, true) == MessageType::response, "tagged response");
        sender.receive(response[0].bytes, 51820);
        require(owner->complete_send(response[0], true, now), "finish WARP response");
        transfer(MessageType::transport);
        auto const& delivered = owner->received();
        require(delivered.size() == 1 && delivered.front().peer == *peer && delivered.front().ip_packet == packet,
                "WARP transport reaches the selected peer");
    }
}

int main() {
    test_wireguard_multi_peer_and_on_demand();
    test_retries();
    test_ip_endpoint();
    test_completed_storage();
    test_reserved_input();
    test_blocked_tcp();
    test_tcp_batch(false);
    test_tcp_batch(true);
    test_lost_ack();
    test_receive_growth();
    for (bool ipv6 : {false, true})
        for (bool negotiated : {false, true})
            for (bool scale : {false, true}) test_tcp_options(ipv6, negotiated, scale);
    auto context = corosio::make_io_context(false);
    bool done = false;
    capy::run_async(context.get_executor())(exercise(context, done));
    context.run_for(std::chrono::seconds(5));
    return done ? 0 : 1;
}
