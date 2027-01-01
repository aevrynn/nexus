// One host-owned physical or layered channel. Only opaque numeric IDs
// and borrowed buffers are visible to the application.
module;
#include "../../../include/nexus/protocol_ip.h"
module relay:plugin_ip_channel;
import std;
import capy;
import corosio;
import net.unified_stream;
import net.udp_socket;
import net.udp_connect;
import platform.ip_address;
import platform.socket_fast_io;
import platform.socket_options;
import relay.endpoints.vpn_dns_registry;
import :types;
import :route_interface;
import :session_interface;
import :tunnel_facade;
import :internal_decls;
import :stream_dial;
import :plugin_ip;
#ifdef MCPP_FEATURE_TLS_DIAL
import tls.profiles;
import tls.byte_stream;
import tls.connector;
import :tls_dial;
#endif

namespace relay::endpoints::ip_detail {
    using Time = Clock::time_point;
    auto deadline(std::uint64_t ms) noexcept -> Time {
        using namespace std::chrono;
        if (ms >= static_cast<std::uint64_t>(duration_cast<milliseconds>(Time::max().time_since_epoch()).count()))
            return Time::max();
        return Time(duration_cast<Clock::duration>(milliseconds(ms)));
    }

    auto destination(nx_destination const& d, std::optional<std::size_t> bootstrap) -> std::optional<DialTarget> {
        if (!d.port || !d.length) return {};
        if (!d.family) {
            auto name = std::string_view(reinterpret_cast<char const*>(d.host), d.length);
            if (name.find('\0') != name.npos) return {};
            return DialTarget{std::string(name), d.port, bootstrap};
        }
        if ((d.family != 4 || d.length != 4) && (d.family != 6 || d.length != 16)) return {};
        auto name = platform::format_ip_address(std::span(d.host).first(d.length));
        if (!name) return {};
        return DialTarget{std::move(*name), d.port, {}};
    }

    // Worker resources outlive the first flow. Never retain that flow's
    // Session or DNS operation while a shared tunnel is serving other flows.
    auto inherit(Session& target, Session const& origin) -> void {
        target.dns = origin.dns;
        target.local_dns = origin.local_dns;
        target.route_snapshot = origin.route_snapshot;
        target.dns_transport_override = origin.dns_transport_override;
        target.tunnel_factories = origin.tunnel_factories;
        target.direct_connect_timeout_ms = origin.direct_connect_timeout_ms;
        target.direct_tcp_options = origin.direct_tcp_options;
        target.network_monitor = origin.network_monitor;
        target.network_metadata = origin.network_metadata;
#ifdef NEXUS_ENABLE_FAKEIP
        target.fakeip = origin.fakeip;
        target.fakeip_view = origin.fakeip_view;
#endif
    }

    struct Channel {
        std::uint32_t kind;
        DialTarget target;
        Session session;
        DnsSlot resolver;
        net::UdpEndpoint peer{};
        std::vector<net::UdpEndpoint> physical;
        std::optional<io::udp_socket> udp;
        platform::SocketPeer address{};
        std::optional<StreamDial> dial;
        net::UnifiedStreamSocket stream;
#ifdef MCPP_FEATURE_TLS_DIAL
        std::unique_ptr<tls_dial::Connector> secure;
        std::unique_ptr<tls::detail::ByteStream<tls_dial::Connector::Socket>> tls_stream;
#endif
        std::uint64_t reader = 0, writer = 0;
        bool closed = false;

        Channel(std::uint32_t transport, DialTarget destination, io::io_context& context,
                std::optional<OutboundContext> const& environment, Session const& owner)
            : kind(transport), target(std::move(destination)), session(context) {
            // A shared port can outlive its first listener. Select a live
            // resolver and route snapshot for every new physical channel.
            if (environment) {
                environment->init_session(session);
                session.direct_connect_timeout_ms = owner.direct_connect_timeout_ms;
                session.network_monitor = owner.network_monitor;
                session.network_metadata = owner.network_metadata;
            } else inherit(session, owner);
            session.physical_peer = &peer;
            session.physical_peers = &physical;
        }
        ~Channel() { close(); }

        auto close() noexcept -> void {
            if (std::exchange(closed, true)) return;
            resolver.cancel();
            if (udp) udp->close();
            if (dial) dial->cancel();
#ifdef MCPP_FEATURE_TLS_DIAL
            if (tls_stream) tls_stream->cancel();
            if (secure) secure->cancel();
#endif
            session.close();
        }

        auto open_udp(io::io_context& context, platform::SocketBinding const& binding, Time until)
            -> capy::task<bool> {
            std::optional<std::vector<io::endpoint>> resolved;
            if (target.fixed) {
                if (!valid_bootstrap_endpoint(session, *target.fixed)) co_return false;
                resolved.emplace(1, *target.fixed);
            } else {
                resolved = target.bootstrap
                    ? co_await resolve_bootstrap_owned(session, context, resolver, *target.bootstrap, target.host, target.port, until)
                    : co_await resolve_local_owned(session, context, resolver, target.host, target.port, until);
            }
            if (!resolved) co_return false;
            for (auto const& ep : *resolved) {
                if (closed || Clock::now() >= until) co_return false;
                auto& socket = udp.emplace(context);
                auto error = binding.protect_path.empty()
                    ? net::prepare_udp_socket(socket, ep, &binding, until)
                    : co_await net::prepare_protected_udp(socket, ep, binding, until);
                if (closed || Clock::now() >= until || error == std::errc::operation_canceled) co_return false;
                if (error) continue;
                auto [ec] = co_await io::timeout(socket.connect(ep), until);
                if (closed || Clock::now() >= until) co_return false;
                if (ec) continue;
                session.record_physical_peer(ep);
                session.record_physical_candidates(*resolved);
                address = to_socket_peer(ep);
                if (ep.is_v6()) address.scope_id = static_cast<std::uint32_t>(ep.address().to_v6().scope_id());
                co_return true;
            }
            co_return false;
        }

        auto open(io::io_context& context, IpBinding const& binding, TcpSocketOptions const& options,
                  TunnelFactory const* lower, Time until) -> capy::task<bool> {
            session.handshake_deadline = until;
            if (kind == NX_IP_DATAGRAM) co_return co_await open_udp(context, options.binding, until);
            if (kind == NX_IP_STREAM) {
                auto carrier = lower ? StreamCarrier::layered : StreamCarrier::physical;
                auto result = co_await dial.emplace().connect(session, context, carrier, target, options, lower, until, &stream);
                co_return result == TunnelConnectResult::connected;
            }
#ifdef MCPP_FEATURE_TLS_DIAL
            if (kind == NX_IP_TLS && binding.tls_profile) {
                auto const& profile = *binding.tls_profile;
                secure = lower
                    ? std::make_unique<tls_dial::Connector>(context, profile, std::in_place, session, context, *lower,
                          target.host, target.port, target.bootstrap, target.address())
                    : std::make_unique<tls_dial::Connector>(tls::detail::TransportMode::physical, context,
                          tls_dial::Resolver{session, context, target.host, target.port, target.bootstrap, target.address()},
                          profile, options);
                if (co_await secure->start(until) != tls::detail::ConnectResult::connected ||
                    closed || !secure->application()) co_return false;
                tls_stream = std::make_unique<tls::detail::ByteStream<tls_dial::Connector::Socket>>(*secure->application());
                co_return true;
            }
#else
            (void)binding;
#endif
            co_return false;
        }

        auto try_send(std::span<std::uint8_t const> payload) noexcept -> int {
            if (closed || !udp || !udp->is_open()) return -1;
            // Using send on a connected datagram socket avoids encoding the
            // address again. Empty packets need an actual async send.
            if (writer || payload.empty() || !platform::has_nonblock_udp_sendto()) return 0;
            auto r = platform::try_send_nonblock(platform::to_socket_handle(udp->native_handle()), std::as_bytes(payload));
            if (r.status == platform::FastIoStatus::ok) return r.bytes == payload.size() ? 1 : -1;
            return r.status == platform::FastIoStatus::error ? -1 : 0;
        }

        auto read(std::span<std::uint8_t> data, Time until, std::size_t& bytes) -> capy::task<int> {
            auto timed = until != Time::max();
#ifdef MCPP_FEATURE_TLS_DIAL
            if (tls_stream) {
                auto n = co_await tls_stream->read(data, timed ? std::optional(until) : std::nullopt);
                if (!n) co_return NX_TASK_FAILED;
                bytes = *n;
                co_return bytes ? NX_TASK_OK : NX_TASK_EOF;
            }
#endif
            if (udp && platform::has_nonblock_udp_recvfrom()) {
                // POSIX recv may otherwise return a truncated datagram as a
                // successful read. Only hand complete wire packets to the port.
                auto handle = platform::to_socket_handle(udp->native_handle());
                while (!closed) {
                    auto r = platform::try_recvfrom_nonblock(handle, std::as_writable_bytes(data));
                    if (r.truncated || r.status == platform::FastIoStatus::error) co_return NX_TASK_FAILED;
                    if (r.status == platform::FastIoStatus::ok) {
                        bytes = r.bytes;
                        co_return NX_TASK_OK;
                    }
                    if (r.status != platform::FastIoStatus::would_block) break;
                    auto wait = udp->wait(io::wait_type::read);
                    auto [ec] = timed ? co_await io::timeout(std::move(wait), until) : co_await std::move(wait);
                    if (ec) co_return capy::is_timeout(ec) ? NX_TASK_TIMEOUT : NX_TASK_FAILED;
                }
            }
            if (closed) co_return NX_TASK_CANCELLED;
            capy::mutable_buffer buffer(data.data(), data.size());
            if (udp) {
                auto op = udp->recv(buffer);
                auto [ec, n] = timed ? co_await io::timeout(std::move(op), until) : co_await std::move(op);
                if (ec) co_return capy::is_timeout(ec) ? NX_TASK_TIMEOUT : NX_TASK_FAILED;
                if (n > data.size()) co_return NX_TASK_FAILED;
                bytes = n;
                co_return NX_TASK_OK;
            }
            auto op = stream.read_some(buffer);
            auto [ec, n] = timed ? co_await io::timeout(std::move(op), until) : co_await std::move(op);
            if (n > data.size()) co_return NX_TASK_FAILED;
            bytes = n;
            if (ec && capy::is_timeout(ec)) co_return NX_TASK_TIMEOUT;
            if (capy::is_eof(ec) || (!ec && !n)) co_return NX_TASK_EOF;
            co_return ec ? NX_TASK_FAILED : NX_TASK_OK;
        }

        auto write(std::span<std::uint8_t const> data, Time until, std::size_t& bytes) -> capy::task<int> {
            auto timed = until != Time::max();
#ifdef MCPP_FEATURE_TLS_DIAL
            if (tls_stream) {
                if (!co_await tls_stream->send(data, timed ? std::optional(until) : std::nullopt)) co_return NX_TASK_FAILED;
                bytes = data.size();
                co_return NX_TASK_OK;
            }
#endif
            if (udp) {
                auto op = udp->send(capy::const_buffer(data.data(), data.size()));
                auto [ec, n] = timed ? co_await io::timeout(std::move(op), until) : co_await std::move(op);
                if (n == data.size()) bytes = n;
                if (ec && capy::is_timeout(ec)) co_return NX_TASK_TIMEOUT;
                co_return !ec && n == data.size() ? NX_TASK_OK : NX_TASK_FAILED;
            }
            while (!data.empty() && !closed) {
                if (Clock::now() >= until) co_return NX_TASK_TIMEOUT;
                auto op = stream.write_some(capy::const_buffer(data.data(), data.size()));
                auto [ec, n] = timed ? co_await io::timeout(std::move(op), until) : co_await std::move(op);
                if (n > data.size()) co_return NX_TASK_FAILED;
                bytes += n;
                if (ec || !n) co_return capy::is_timeout(ec) ? NX_TASK_TIMEOUT : NX_TASK_FAILED;
                data = data.subspan(n);
            }
            co_return data.empty() ? NX_TASK_OK : NX_TASK_CANCELLED;
        }
    };

}
