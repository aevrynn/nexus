// Shared Snell v5/v6 inbound stream/packet bridges and request-dispatch loop.
module relay:snell_inbound_core;
import std;
import snell.record;
import snell.packet;
import relay.stream_relay;
import net.datagram_frame;
import net.stream_datagrams;
import rules;
import capy;
import corosio;
import :snell_common;

namespace relay::snell_detail {
    template<class StreamT>
    struct SnellInboundStream {
        StreamT stream;
        template<class... Args>
        explicit SnellInboundStream(Args&&... args) : stream(std::forward<Args>(args)...) {}
        auto read(std::span<std::uint8_t> b) { return stream.read(b, Clock::now() + 300s); }
        auto send(std::span<std::uint8_t const> b) { return stream.send(b, Clock::now() + 300s); }
        auto close_output() { return stream.close_output(Clock::now() + 300s); }
        auto cancel() noexcept -> void { stream.cancel(); }
    };

    template<class Traits>
    class SnellInboundPacketBridge {
        typename Traits::PacketState packets_;
        capy::async_mutex send_lock_;
        net::DatagramDecoder input_{net::DatagramFraming{}};
        std::optional<snell::Packet> early_;
        snell::Bytes output_;
        std::size_t offset_ = 0;
    public:
        SnellInboundPacketBridge(typename Traits::Socket& s, typename Traits::Reader r,
                                 typename Traits::Writer w, std::optional<snell::Packet> early)
            : packets_(s, std::move(r), std::move(w)), early_(std::move(early)) {}
        auto cancel() noexcept -> void { packets_.cancel(); }
        auto read(std::span<std::uint8_t> data, Clock::time_point deadline)
            -> capy::task<std::expected<std::size_t, std::string>> {
            if (data.empty()) co_return std::unexpected(std::string("empty ") + Traits::kLabel + " packet buffer");
            if (offset_ == output_.size()) {
                std::optional<snell::Packet> packet;
                if (early_) {
                    packet = std::move(early_);
                    early_.reset();
                } else {
                    auto value = co_await packets_.receive(deadline);
                    if (!value) co_return std::unexpected(std::string(Traits::kLabel) + " packet receive failed");
                    packet = std::move(*value);
                }
                auto frame = snell_packet_to_frame(*packet, true);
                if (!frame) { cancel(); co_return std::unexpected(frame.error()); }
                output_ = std::move(*frame);
                offset_ = 0;
            }
            auto n = std::min(data.size(), output_.size() - offset_);
            std::ranges::copy(std::span(output_).subspan(offset_, n), data.begin());
            offset_ += n;
            co_return n;
        }
        auto send(std::span<std::uint8_t const> wire, Clock::time_point deadline) -> capy::task<bool> {
            auto [ec, lock] = co_await send_lock_.scoped_lock();
            if (ec) co_return false;
            auto packet = snell_frame_to_packet(input_, wire, false);
            if (!packet) { cancel(); co_return false; }
            co_return co_await packets_.send(*packet, deadline);
        }
    };

    template<class Traits>
    auto serve_snell_inbound(Session& session, corosio::io_context& context,
                             rules::RouteProgram const& policy, typename Traits::Profile& profile) -> capy::task<> {
        auto fail = [&] { session.close(); session.done = true; };
        auto deadline = session.started + 10s;
        typename Traits::SocketHolder sock_holder(session.client, profile);
        auto& socket = sock_holder.socket();
        auto start = co_await profile.owner.start(socket, deadline);
        if (!start || session.closed) { fail(); co_return; }
        auto request = std::move(start->request);
        auto early = std::move(start->early);
        std::optional<std::size_t> initial_user = start->user_index;
        if (!Traits::admit_user(session, profile, initial_user)) { fail(); co_return; }
        std::optional<typename Traits::Reader> reader(std::move(start->reader));
        std::optional<typename Traits::Writer> writer;

        auto send_error = [&](std::uint8_t code, std::string_view msg) -> capy::task<> {
            if (session.closed) co_return;
            auto err_dl = Clock::now() + 2s;
            session.handshake_deadline = std::max(session.handshake_deadline, err_dl + 300ms);
            bool sent = co_await Traits::send_error(socket, profile, writer, code, msg, err_dl);
            if (!sent || session.closed) co_return;
            co_await snell_drain_after_error(session);
        };

        for (;;) {
            if (request.command == 0) {
                (void)co_await Traits::send_pong(socket, profile, writer, deadline);
                fail();
                co_return;
            }
            if (request.command == 1 || request.command == 5) {
                auto destination = snell_target_request(request.host, request.port);
                if (!destination) { co_await send_error(1, "invalid target"); fail(); co_return; }
                auto dialed = co_await snell_dial_target(session, context, policy, *destination, early, deadline);
                if (!dialed.ok || session.closed) {
                    if (!session.closed && !dialed.reject_drop) co_await send_error(dialed.error_code, "dial failed");
                    fail();
                    co_return;
                }
                if (!co_await Traits::send_tunnel_ack(socket, profile, writer, deadline) || session.closed) {
                    fail();
                    co_return;
                }
                SnellInboundStream<typename Traits::ServerStream> incoming(
                    socket, std::move(*reader), std::move(*writer), std::move(early));
                reader.reset();
                writer.reset();
                session.relaying = true;
                session.touched = Clock::now();
                try {
                    (void)co_await capy::when_all(
                        stream_relay::direction(session, stream_relay::upload(session, incoming)),
                        stream_relay::direction(session, stream_relay::download(session, incoming)));
                } catch (...) {
                    fail();
                    throw;
                }
                session.end_traffic();
                if (request.command != 5 || session.closed) { fail(); co_return; }
                auto reusable = incoming.stream.finish();
                if (!reusable) { fail(); co_return; }
                reader.emplace(std::move(reusable->first));
                writer.emplace(std::move(reusable->second));
                session.target.close();
                session.tunnel = {};
#ifdef NEXUS_ENABLE_FAKEIP
                session.fakeip_target.reset();
#endif
                session.touched = Clock::now();
                auto next = co_await Traits::receive_next(socket, profile, *reader, session, initial_user, Clock::now() + 300s);
                if (!next || session.closed) { fail(); co_return; }
                request = std::move(next->first);
                early = std::move(next->second);
                session.started = Clock::now();
                session.handshake_deadline = session.started + 10s;
                session.relaying = false;
                deadline = session.handshake_deadline;
                continue;
            }
            if (request.command == 6) {
                if (session.ordered_tcp && !session.ordered_tcp->udp) { fail(); co_return; }
                auto pending = Traits::parse_early_packet(early);
                if (!pending) { fail(); co_return; }
                if (!co_await Traits::send_tunnel_ack(socket, profile, writer, deadline) || session.closed) {
                    fail();
                    co_return;
                }
                SnellInboundPacketBridge<Traits> incoming(socket, std::move(*reader), std::move(*writer), std::move(*pending));
                session.relaying = true;
                session.touched = Clock::now();
                session.begin_traffic(TrafficProtocol::snell_udp, 0);
                session.select_traffic_path(ConnectPath::datagrams);
                auto resolver = [&](std::string name, std::uint16_t port, Clock::time_point limit) {
                    return resolve_udp_domain(session, context, std::move(name), port, limit);
                };
                auto source = source_endpoint(
                    session, session.ordered_tcp || policy.needs_source() || session.dns_requirements().source);
                auto router = session.ordered_tcp
                    ? ordered_datagram_router(session, context, source) : net::stream_datagrams::OrderedRouter{};
                net::stream_datagrams::Server state(
                    session, context, incoming, policy, resolver,
                    net::DatagramFraming{}, net::ProxyAddress{}, source, std::move(router));
                try {
                    (void)co_await capy::when_all(net::stream_datagrams::tasks(state));
                } catch (...) {
                    fail();
                    state.cancel();
                    throw;
                }
                fail();
                co_return;
            }
            fail();
            co_return;
        }
    }
}
