export module relay:stream_datagrams;
import std;
import capy;
import corosio;
import net.udp_socket;
import net.datagram_frame;
import relay.plugin;
import rules;
import net.stream_datagrams;
import net.stream_datagram_reply;
import net.stream_datagram_quic;
import sniff.udp_quic;
import :types;
import :route_interface;
import :session_interface;
import :internal_decls;

namespace relay {
    using DatagramAssociation = net::stream_datagrams::Association<Session>;

    export struct UdpDomainResolver {
        Session& session;
        io::io_context& context;
        net::UdpEndpoint const* source = nullptr;
        auto operator()(std::string name, std::uint16_t port, Clock::time_point deadline) const {
            return resolve_udp_domain(session, context, std::move(name), port, deadline, source);
        }
    };
}

// Instantiate the session-only state machines before the inbound adapters.
// The transparent proxy still specializes routing for its target filter.
template auto net::stream_datagrams::inspect_quic(relay::DatagramAssociation&, relay::DatagramAssociation::Packet&,
    std::chrono::steady_clock::time_point, std::uint32_t, std::uint32_t) -> capy::task<sniff::QuicProbeResult>;
template auto net::stream_datagrams::forward(relay::DatagramAssociation&, std::size_t, net::UdpEndpoint,
    std::span<std::uint8_t const>, std::chrono::steady_clock::time_point) -> capy::task<bool>;
template auto net::stream_datagrams::timeout(relay::DatagramAssociation&) -> capy::task<capy::results<>>;
template auto net::stream_datagrams::route_packet(relay::DatagramAssociation&, relay::DatagramAssociation::Packet&,
    relay::UdpDomainResolver&, std::nullptr_t) -> capy::task<net::stream_datagrams::PacketAction>;

template auto net::stream_datagrams::download(relay::DatagramAssociation&,net::stream_datagrams::AsyncReplies)
    -> capy::task<capy::results<>>;
template auto net::stream_datagrams::tunnel_download(relay::DatagramAssociation&,std::size_t,net::stream_datagrams::AsyncReplies)
    -> capy::task<capy::results<>>;
template auto net::stream_datagrams::process_packets<false>(relay::DatagramAssociation&,relay::UdpDomainResolver&,
    std::nullptr_t,net::stream_datagrams::AsyncReplies) -> capy::task<capy::results<>>;
template auto net::stream_datagrams::process_packets<true>(relay::DatagramAssociation&,relay::UdpDomainResolver&,
    std::nullptr_t,net::stream_datagrams::AsyncReplies) -> capy::task<capy::results<>>;


namespace relay {
    namespace {
        // A direct reply, a DNS reply and replies from independent tunnel
        // readers may all be ready at once. The codec has a single writer.
        struct DatagramStream {
            plugin::Stream& stream;
            capy::async_mutex writer;
            explicit DatagramStream(plugin::Stream& input) : stream(input) {}
            auto read(std::span<std::uint8_t> bytes, Clock::time_point deadline) {
                return stream.read(bytes, deadline);
            }
            auto send(std::span<std::uint8_t const> bytes, Clock::time_point deadline) -> capy::task<bool> {
                auto [ec, lock] = co_await writer.scoped_lock();
                if (ec || Clock::now() >= deadline) co_return false;
                co_return co_await stream.send(bytes, deadline);
            }
            auto cancel() noexcept -> void { stream.cancel(); }
        };
    }

    auto serve_framed_datagrams(Session& session, corosio::io_context& context,
        rules::RouteProgram const& policy, plugin::Stream& incoming, net::DatagramFraming framing,
        net::ProxyAddress destination, std::span<std::uint8_t const> initial = {}) -> capy::task<> {
        auto source = source_endpoint(session, session.ordered_tcp || policy.needs_source() || session.dns_requirements().source);
        auto router = session.ordered_tcp ? ordered_datagram_router(session, context, source)
                                          : net::stream_datagrams::OrderedRouter{};
        DatagramStream packets{incoming};
        net::stream_datagrams::Server state(session, context, packets, policy, UdpDomainResolver{session, context},
            framing, destination, source, std::move(router));
        try { (void)co_await net::stream_datagrams::run(state, initial); }
        catch (...) { session.close(); state.cancel(); throw; }
    }
}
