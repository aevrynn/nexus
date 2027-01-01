module;
#include "../../../include/nexus/protocol_packet_stream.h"
module relay:packet_routing;
import std;
import net.datagram_frame;
import net.stream_datagrams;
import net.udp_socket;
import net.packet_ports;
import net.packet_channel;
import rules;
import relay.plugin;
import relay.packet_listener;
import platform.socket_options;
import capy;
import corosio;
import :stream_datagrams;
import :types;
import :route_interface;
import :session_interface;
import :internal_decls;

namespace relay::packet_routing {
    struct Routed {
        static constexpr bool native_packets = true;
        Session& session;
        packet_listener::TaskStream& lower;
        net::PacketCodec codec;
        capy::async_mutex writer;
        std::vector<std::uint8_t> output;

        auto upload_task(DatagramAssociation& state) -> capy::task<capy::results<>> {
            using namespace std::chrono_literals;
            struct Guard {
                Session& session;
                DatagramAssociation& state;
                ~Guard() { session.close(); state.cancel(); }
            } guard{session, state};
            std::array<std::uint8_t, 16384> buffer;
            while (!session.closed) {
                auto n = co_await lower.read(buffer);
                if (!n || !*n || *n > buffer.size()) break;
                auto bytes = net::PacketInput(buffer).first(*n);
                while (!bytes.empty() && !session.closed) {
                    auto parsed = codec.receive(bytes);
                    if (!parsed) { session.close(); break; }
                    if (!*parsed) break;
                    auto const& frame = **parsed;
                    if (frame.status != NX_READY || !(frame.event.flags & NX_ASSOC_PAYLOAD)) continue;
                    auto peer = net::packet_address(frame.event.peer);
                    if (!peer) { session.close(); break; }
                    // Borrow the input while waiting. The routing queue owns
                    // the payload only after admission to its byte budget.
                    auto received = Clock::now();
                    auto deadline = received + DatagramAssociation::Packet::budget;
                    auto space = [&] {
                        return state.pending.size() < 64 &&
                               state.pending_bytes + frame.payload.size() <= 1024 * 1024;
                    };
                    while (!session.closed && Clock::now() < deadline && !space()) {
                        state.space_wake.clear();
                        if (space()) break;
                        (void)co_await corosio::timeout(state.space_wake.wait(), std::min(deadline, Clock::now() + 250ms));
                    }
                    if (!session.closed && Clock::now() < deadline) {
                        state.pending.push_back({*peer, {frame.payload.begin(), frame.payload.end()}, received, session.ingress});
                        state.pending_bytes += frame.payload.size();
                        state.notify_pending();
                    }
                }
            }
            co_return capy::results<>{};
        }

        auto send_packet(net::ProxyAddress const& address, net::PacketInput payload) -> capy::task<bool> {
            auto [error, guard] = co_await writer.scoped_lock();
            if (error || session.closed) co_return false;
            nx_association event{.flags = NX_ASSOC_PAYLOAD, .peer = net::packet_destination(address),
                                 .payload_size = payload.size()};
            auto frame = codec.encode(event, payload, output);
            if (!frame) co_return frame.error() == net::PacketError::denied;
            auto sent = co_await lower.write(frame->wire);
            co_return codec.finish(frame->transaction, sent) && sent;
        }
    };

    using Handover = net::channel::ServerDirect::Handover;

    auto serve(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
               plugin::Stream& stream, net::PacketTransport transport, Handover* handover,
               std::string_view principal, std::optional<net::ProxyAddress> peer = {},
               TrafficProtocol protocol = TrafficProtocol::plugin_udp) -> capy::task<> {
        if (transport.kind == net::PacketTransportKind::framed) {
            if (transport.framing.connected && !peer) co_return;
            co_await serve_framed_datagrams(session, context, policy, stream, transport.framing,
                                            peer.value_or(net::ProxyAddress{}));
            co_return;
        }
        if (transport.kind != net::PacketTransportKind::channel) co_return;
        packet_listener::TaskStream lower{session, stream};
        if (session.ordered_tcp) {
            UdpDomainResolver resolver{session, context};
            auto source = source_endpoint(session, true);
            auto router = ordered_datagram_router(session, context, source);
            Routed adapter{session, lower, net::PacketCodec(transport, stream.state(), NX_ASSOC_ROUTED, 0)};
            if (!adapter.codec.active()) co_return;
            net::stream_datagrams::Server state(session, context, adapter, policy, resolver,
                net::DatagramFraming{}, net::ProxyAddress{}, source, std::move(router));
            struct Guard {
                Session& session;
                decltype(state)& task;
                ~Guard() { session.close(); task.cancel(); }
            } guard{session, state};
            (void)co_await net::stream_datagrams::run(state);
            co_return;
        }
        packet_listener::Resolver resolver{session, context};
        auto source = source_endpoint(session, policy);
        packet_listener::Server ports(lower, resolver, transport, stream.state(), policy, 0,
            source ? &*source : nullptr, session.auth_user,
            session.direct_tcp_options ? &session.direct_tcp_options->binding : nullptr,
            packet_listener::FlowAccounting(session, protocol));
        if (handover) ports.enable_handover(*handover, principal);
        try {
            (void)co_await capy::when_all(packet_listener::read(session, ports), packet_listener::poll(session, ports),
                                          packet_listener::timeout(session, ports, resolver));
        } catch (...) { ports.cancel(); throw; }
    }
}
