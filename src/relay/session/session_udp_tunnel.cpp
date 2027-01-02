// Routed datagram association sender and reader tasks.
module;

module relay;
import :session_udp_alias_tunnel;
import std;
import capy;
import corosio;
import net.datagram_frame;
import net.lazy_readers;
import net.udp_association;
import net.associated_udp_ingress;
import net.associated_udp_route;
import net.packet_channel;
import crypto;

namespace relay::session_udp_detail {
    auto datagram_tunnel_sender(Session& session, io::io_context& context, net::associated_udp::UdpIngress& ingress, DatagramTunnels& state)
        -> capy::task<capy::results<>> {
        try {
            std::optional<Clock::time_point> retry_deadline;
            std::vector<std::uint8_t> tx_frame;
            while (!session.closed) {
                ingress.changed().clear();
                auto packet = ingress.pending_tunnel();
                if (!packet) { auto [error] = co_await ingress.changed().wait(); if (error) session.close(); continue; }
                if (Clock::now() >= packet->deadline) { retry_deadline.reset(); ingress.complete_tunnel(); continue; }
#ifdef NEXUS_ENABLE_FAKEIP
                if (packet->alias) {
                    auto outbound = packet->outbound - 2;
                    auto sent = AliasDatagramTunnels::Send::dropped;
                    if (session.tunnel_factories && outbound < session.tunnel_factories->size()) {
                        if (!state.aliases) state.aliases = std::make_unique<AliasDatagramTunnels>(ingress, state.alias_cap, state.ordinary_limit());
                        sent = co_await state.aliases->send(session, context, state.readers, *packet,
                            (*session.tunnel_factories)[outbound]);
                    }
                    if (sent == AliasDatagramTunnels::Send::retry) {
                        // The exhausted alias is closed and detached by send().
                        // Let its canceled reader drain before retrying the same packet.
                        co_await capy::yield_to_executor();
                        continue;
                    }
                    ingress.complete_tunnel(sent == AliasDatagramTunnels::Send::forwarded);
                    continue;
                }
#endif
                state.active_deadline = retry_deadline ? std::min(packet->deadline, *retry_deadline) : packet->deadline;
                ingress.wake();
                retry_deadline.reset();
                struct ActivePacket { DatagramTunnels& state; ~ActivePacket() { state.active_deadline.reset(); } } active{state};
                if (Clock::now() >= *state.active_deadline) { session.close(); break; }
                auto outbound = packet->outbound - 2;
                if (!session.tunnel_factories || outbound >= session.tunnel_factories->size()) {
                    ingress.complete_tunnel(); continue;
                }
                auto const& factory = (*session.tunnel_factories)[outbound];
                auto target = packet->target;
                auto cancel_victim = [&](DatagramTunnelSlot& v) noexcept {
                    v.rotating = true; v.ready = false; v.readiness.clear();
                    ingress.interrupt_replies();
                    if (v.channel) v.channel->cancel();
                    else
                    if (v.tunnel) v.tunnel->cancel();
                };
                std::size_t index = 0; bool evicted = false;
                if (factory.packet_fixed_peer) {
                    auto sel = state.fixed.select_or_evict(outbound, target, cancel_victim);
                    if (!sel) { ingress.complete_tunnel(); continue; }
                    index = state.routed.soft_cap() + sel->index; evicted = sel->evicted;
                } else {
                    auto key = (static_cast<std::uint64_t>(outbound) << 1) | (!factory.packet_dual_family && target.family == 6 ? 1u : 0u);
                    auto sel = state.routed.select_or_evict(key, cancel_victim);
                    if (!sel) { ingress.complete_tunnel(); continue; }
                    index = sel->index; evicted = sel->evicted;
                }
                auto& slot = state.slot_at(index);
                if (evicted) {
                    while (!session.closed && slot.reader_active && Clock::now() < *state.active_deadline) {
                        slot.reader_done.clear();
                        if (!slot.reader_active) break;
                        auto [error] = co_await io::timeout(slot.reader_done.wait(), *state.active_deadline);
                        if (error && session.closed) break;
                    }
                    if (session.closed || Clock::now() >= *state.active_deadline) { session.close(); break; }
                    slot.channel.reset(); slot.handover = 0;
                    slot.tunnel = {}; slot.authorization = {}; slot.rotating = false;
                }
                if (!slot.tunnel) {
                    state.active_deadline = std::min(*state.active_deadline, Clock::now() + std::chrono::milliseconds(factory.timeout_ms));
                    ingress.wake();
                    slot.outbound = packet->outbound;
                    slot.tunnel = factory(session, context);
                    if (!slot.tunnel) { ingress.complete_tunnel(); continue; }
                    auto transport = slot.tunnel->packet_transport();
                    if (transport.kind == net::PacketTransportKind::none) { slot.tunnel = {}; ingress.complete_tunnel(); continue; }
                    if (Clock::now() >= *state.active_deadline) { session.close(); break; }
                    auto connected = co_await slot.tunnel->connect_packets(packet_address(target), *state.active_deadline);
                    if (session.closed || Clock::now() >= *state.active_deadline) { session.close(); break; }
                    if (connected != TunnelConnectResult::connected) { session.close(); break; }
                    slot.native = transport.native;
                    if (transport.kind == net::PacketTransportKind::channel) {
                        slot.packet_stream.tunnel = &slot.tunnel;
                        slot.packet_stream.deadline = &state.active_deadline; slot.packet_stream.closed = &session.closed;
                        slot.channel = std::make_unique<net::PacketChannel<ChannelStream>>(slot.packet_stream, transport);
                        if (!slot.channel->active()) { session.close(); break; }
                    } else if (transport.kind == net::PacketTransportKind::framed) {
                        slot.framing = transport.framing;
                        if (transport.preface) {
                            net::PacketPreface preface;
                            auto request = preface.write(*transport.preface, packet_address(target), false);
                            if (request.empty() || Clock::now() >= *state.active_deadline || !co_await slot.tunnel->send(request) || session.closed || Clock::now() >= *state.active_deadline) { session.close(); break; }
                        }
                    }
                    slot.rotating = false;
                    slot.ready = true;
                    if (!state.readers.request(index)) { session.close(); state.cancel(); break; }
                    slot.readiness.set();
                }
                if (session.closed || Clock::now() >= *state.active_deadline) { session.close(); break; }
                auto credit = session.reserve_principal_datagram(true, packet->packet.data.size());
                if (!credit) { ingress.complete_tunnel(); continue; }
                if (slot.channel) {
                    credit->submit();
                    // Carry the opaque association key through carrier rotation, never through eviction.
                    if (!slot.handover) {
                        std::array<std::uint8_t, 8> random;
                        if (!crypto::random_bytes(random)) { session.close(); break; }
                        slot.handover = std::bit_cast<std::uint64_t>(random);
                    }
                    auto sent = co_await slot.channel->send(packet_address(target), packet->packet.data, slot.handover);
                    if (!sent) {
                        if (sent.error() == net::PacketError::rotate) {
                            // The reader may be suspended inside the old client. Cancel it,
                            // wait until it has left, then destroy the client before its tunnel.
                            cancel_victim(slot);
                            while (!session.closed && slot.reader_active && Clock::now() < *state.active_deadline) {
                                slot.reader_done.clear();
                                if (!slot.reader_active) break;
                                auto [error] = co_await io::timeout(slot.reader_done.wait(), *state.active_deadline);
                                if (error && session.closed) break;
                            }
                            if (session.closed || Clock::now() >= *state.active_deadline) { session.close(); break; }
                            slot.channel.reset(); slot.tunnel = {};
                            retry_deadline = state.active_deadline;
                            credit->complete(0);
                            continue; // Retry the same queued datagram on a fresh stream.
                        }
                        session.close();
                        break;
                    }
                    credit->complete(packet->packet.data.size());
                    session.count_traffic(true, packet->packet.data.size(), true, packet->outbound);
                    if (session.closed || Clock::now() >= *state.active_deadline) { session.close(); break; }
                    session.touched = Clock::now(); ingress.complete_tunnel(true); continue;
                }
                auto destination = packet_address(target);
                if (!slot.native && !net::encode_datagram_into(tx_frame, slot.framing, destination, packet->packet.data)) {
                    ingress.complete_tunnel(); continue;
                }
                auto token = slot.authorization.begin(target);
                if (!token) { ingress.complete_tunnel(); continue; }
                if (Clock::now() >= *state.active_deadline) {
                    (void)slot.authorization.finish(*token, false); session.close(); break;
                }
                credit->submit();
                auto sent = slot.native ? co_await slot.native.send(destination, packet->packet.data)
                                        : co_await slot.tunnel->send(tx_frame);
                if (sent) {
                    credit->complete(packet->packet.data.size());
                    session.count_traffic(true, packet->packet.data.size(), true, packet->outbound);
                }
                sent = sent && !session.closed && Clock::now() < *state.active_deadline;
                (void)slot.authorization.finish(*token, sent);
                if (!sent || session.closed) { session.close(); break; }
                session.touched = Clock::now(); ingress.complete_tunnel(true);
            }
            state.cancel(); co_return capy::results<>{};
        } catch (...) { state.cancel(); session.close(); throw; }
    }

    auto datagram_tunnel_reader(Session& session, net::associated_udp::UdpIngress& ingress, DatagramTunnels& state, std::size_t index)
        -> capy::task<capy::results<>> {
        try {
#ifdef NEXUS_ENABLE_FAKEIP
            if (index >= state.ordinary_limit())
                co_return co_await state.aliases->read(session, ingress, state.readers, index - state.ordinary_limit());
#endif
            auto& slot = state.slot_at(index);
            for (;;) {
                while (!session.closed && !state.readers.stopped() && !slot.ready) {
                    auto [error] = co_await slot.readiness.wait(); if (error) session.close();
                }
                if (session.closed || state.readers.stopped()) co_return capy::results<>{};
                slot.reader_active = true;
                if (slot.channel) {
                    while (!session.closed && !slot.rotating) {
                        auto reply = co_await slot.channel->read();
                        if (!reply) { if (!slot.rotating) session.close(); break; }
                        if (reply->address.family == net::ProxyAddressFamily::domain) { session.close(); break; }
                        net::associated_udp::UdpPeer source{reply->address.family == net::ProxyAddressFamily::ipv4 ? std::uint8_t{4} : std::uint8_t{6}, {}, reply->address.port};
                        std::copy_n(reply->address.bytes.begin(), reply->address.length, source.address.begin());
                        while (!slot.rotating && !session.closed) {
                            auto queued = ingress.queue_tunnel_reply(source, reply->payload, slot.outbound);
                            if (!queued) { session.close(); break; }
                            if (*queued != net::associated_udp::UdpReplyStatus::busy) break;
                            auto [error] = co_await ingress.wait_reply_space();
                            if (error) { session.close(); break; }
                        }
                    }
                } else
                {
                    auto peer = index < state.routed.soft_cap() ? net::ProxyAddress{} : packet_address(state.fixed.peer(index - state.routed.soft_cap()));
                    co_await read_addressed_replies(session, ingress, slot.tunnel, slot.authorization, slot.framing, slot.native, slot.outbound, peer, nullptr, &slot.rotating);
                    if (!slot.rotating) session.close();
                }
                slot.reader_active = false; slot.reader_done.set();
                if (!slot.rotating || session.closed) co_return capy::results<>{};
            }
        } catch (...) { session.close(); throw; }
    }
}
