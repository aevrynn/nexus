module relay;
import std;
import capy;
import corosio;
import rules;
import socks5;
import sniff.tcp;
import sniff.tcp_io;
import net.socket_stream;
import net.datagram_frame;
import relay.plugin;
import relay.stream_relay;
import :types;
import :route_interface;
import :session_interface;
import :traffic_interface;
import :internal_decls;
#ifdef MCPP_FEATURE_STREAM_DATAGRAMS
import net.stream_datagrams;
import :stream_datagrams;
#endif

namespace relay {
    namespace {
        using RawStream = net::SocketByteStream<corosio::tcp_socket>;

        // Only a sniff deadline is recoverable. A read completing at its boundary
        // must still pass every received byte to the plugin's incremental decoder.
        struct PluginInput : RawStream {
            corosio::tcp_socket& socket;
            bool sniffing = false;
            bool timed_out = false;

            explicit PluginInput(corosio::tcp_socket& client) : RawStream(client), socket(client) {}

            auto sniff_read(std::span<std::uint8_t> bytes, Clock::time_point deadline)
                -> capy::task<std::expected<std::size_t, std::error_code>> {
                if (Clock::now() < deadline) {
                    auto [ec, n] = co_await corosio::timeout(
                        socket.read_some(capy::mutable_buffer(bytes.data(), bytes.size())), deadline);
                    if (n > bytes.size()) co_return std::unexpected(std::make_error_code(std::errc::protocol_error));
                    if (n) co_return n;
                    if (!ec || capy::is_eof(ec)) co_return 0;
                    if (!capy::is_timeout(ec)) co_return std::unexpected(ec);
                }
                timed_out = true;
                co_return std::unexpected(std::make_error_code(std::errc::timed_out));
            }
            auto read(std::span<std::uint8_t> bytes, net::StreamDeadline deadline = {}) {
                if (deadline && sniffing) return sniff_read(bytes, *deadline);
                return RawStream::read(bytes, deadline);
            }
        };

        struct PluginConnection {
            PluginInput raw;
            plugin::Stream<PluginInput> stream;
            PluginConnection(corosio::tcp_socket& client, plugin::Profile const& profile)
                : raw(client), stream(profile, raw) {}
        };

        auto sniff_plugin(void* opaque, sniff::TcpSniffer& sniffer, Clock::time_point deadline)
            -> capy::task<sniff::TcpReadResult> {
            auto& in = *static_cast<PluginConnection*>(opaque);
            std::array<std::uint8_t, 4096> bytes;
            for (;;) {
                auto state = sniffer.limit();
                if (state.status != sniff::TcpStatus::need_more) co_return {sniff::TcpReadStop::classified, state, {}};
                if (Clock::now() >= deadline) co_return {sniff::TcpReadStop::deadline, state, {}};
                auto buffer = std::span(bytes).first(std::min(bytes.size(), sniffer.remaining()));
                in.raw.sniffing = true;
                in.raw.timed_out = false;
                auto n = co_await in.stream.read(buffer, deadline);
                in.raw.sniffing = false;
                if (!n) {
                    if (in.raw.timed_out) co_return {sniff::TcpReadStop::deadline, sniffer.current(), {}};
                    co_return {sniff::TcpReadStop::io_error, sniffer.current(), std::make_error_code(std::errc::io_error)};
                }
                if (!*n) co_return {sniff::TcpReadStop::eof, sniffer.finish(), {}};
                if (*n > buffer.size() || sniffer.feed(buffer.first(*n)).consumed != *n)
                    co_return {sniff::TcpReadStop::io_error, sniffer.current(), std::make_error_code(std::errc::protocol_error)};
            }
        }

        auto connect_plugin(Session& session, corosio::io_context& context,
            socks5::Request const& target, PluginConnection& incoming) -> capy::task<capy::results<bool>> {
            auto ok = co_await route_ordered_stream_tcp(session, context, target, &incoming, &sniff_plugin);
            // Wake the sibling error watcher even on a successful connection.
            co_return capy::results<bool>{std::make_error_code(std::errc::operation_canceled), ok};
        }

#ifdef MCPP_FEATURE_STREAM_DATAGRAMS
        auto plugin_datagrams(Session& session, corosio::io_context& context,
            rules::RouteProgram const& policy, plugin::Stream<PluginInput>& incoming) -> capy::task<> {
            if (session.ordered_tcp && !session.ordered_tcp->udp) co_return;
            if (!co_await incoming.reply(true, session.handshake_deadline)) co_return;
            session.begin_traffic(TrafficProtocol::plugin_udp, 0);
            session.select_traffic_path(ConnectPath::datagrams);
            session.relaying = true;
            session.touched = Clock::now();
            auto source = source_endpoint(session, session.ordered_tcp || policy.needs_source() || session.dns_requirements().source);
            auto router = session.ordered_tcp ? ordered_datagram_router(session, context, source)
                                              : net::stream_datagrams::OrderedRouter{};
            net::stream_datagrams::Server state(session, context, incoming, policy, UdpDomainResolver{session, context},
                incoming.framing(), net::ProxyAddress{}, source, std::move(router));
            try { (void)co_await net::stream_datagrams::run(state); }
            catch (...) { session.close(); state.cancel(); throw; }
        }
#endif
    }

    auto serve_plugin(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        plugin::Profile const& profile) -> capy::task<> {
        struct Finish {
            Session& session;
            ~Finish() { if (!session.closed) session.close(); session.done = true; }
        } finish{session};
        PluginConnection incoming(session.client, profile);
        auto accepted = co_await incoming.stream.accept(session.handshake_deadline, session.stop.get_token());
        if (!accepted || session.closed || incoming.stream.served_locally()) co_return;
        auto user = incoming.stream.principal();
        if (!user || (!user->empty() && !session.admit_principal(*user))) {
            (void)co_await incoming.stream.reply(false, session.handshake_deadline);
            co_return;
        }
        if (session.needs_source_owner(policy)) co_await session.inspect_source_owner(context, policy);
        if (session.closed) co_return;
        if (!*accepted) {
#ifdef MCPP_FEATURE_STREAM_DATAGRAMS
            co_await plugin_datagrams(session, context, policy, incoming.stream);
#endif
            co_return;
        }

        auto const& address = **accepted;
        socks5::Request target;
        target.status = socks5::Status::accepted;
        target.command = 1;
        target.address_type = address.family == net::ProxyAddressFamily::ipv4 ? 1
                            : address.family == net::ProxyAddressFamily::ipv6 ? 4 : 3;
        target.address_length = address.length;
        target.port = address.port;
        std::copy_n(address.bytes.begin(), address.length, target.address.begin());
        session.begin_traffic(TrafficProtocol::plugin, target.port);
        bool ok = false;
        if (session.ordered_tcp) {
            auto [signal, connected, watch] = co_await capy::when_all(
                connect_plugin(session, context, target, incoming), watch_client_error(session));
            (void)signal; (void)watch;
            ok = connected;
        } else {
            ok = !(co_await dial(session, context, policy, target, session.handshake_deadline));
        }
        if (session.closed || !co_await incoming.stream.reply(ok, session.handshake_deadline) || !ok) co_return;
        session.relaying = true;
        session.touched = Clock::now();
        (void)co_await capy::when_all(
            stream_relay::direction(session, stream_relay::upload(session, incoming.stream)),
            stream_relay::direction(session, stream_relay::download(session, incoming.stream)));
    }
}
