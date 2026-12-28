// Linux transparent TCP (REDIRECT/TPROXY) and fixed-TCP adapters.
module relay;
import :session_internal;
import std;
import capy;
import corosio;
import platform.network_state;
import platform.socket_fast_io;
import rules;
import relay.tun_tcp_resets;
import socks5;

namespace relay {
    namespace {
        auto redirected_target(io::tcp_socket const& client, io::endpoint bound, bool allow_scoped_dns) -> std::optional<io::endpoint> {
            auto dst = platform::query_original_dst(
                platform::to_socket_handle(client.native_handle()), bound.address().is_v6(), allow_scoped_dns);
            if (!dst) return {};
            if (dst->ipv6) return io::endpoint(io::ipv6_address(dst->address, dst->scope_id), dst->port);
            io::ipv4_address::bytes_type bytes{};
            std::copy_n(dst->address.begin(), bytes.size(), bytes.begin());
            return io::endpoint(io::ipv4_address(bytes), dst->port);
        }

        auto forward_tcp_destination(Session& session, io::io_context& context, rules::RouteProgram const& policy,
            socks5::Request const& destination, TrafficProtocol protocol, bool redirect_dns = false,
            bool dns_hijack_only = false, TcpSetupObserver const* observer = nullptr) -> capy::task<> {
            session.begin_traffic(protocol, destination.port);
            if (session.ordered_tcp) {
                co_await session_detail::ordered_connect(session, context, destination, {},
                    session_detail::ConnectReply::none, redirect_dns, dns_hijack_only, observer);
                co_return;
            }
            if (dns_hijack_only) {
                session.close();
                session.done = true;
                co_return;
            }
            if (auto code = co_await dial(session, context, policy, destination)) {
                if (observer && (!session.closed || session.tcp_failure == TcpResetReason::connect_timeout ||
                                 session.tcp_failure == TcpResetReason::resolve_timeout)) {
                    if (code == 6 && session.tcp_failure == TcpResetReason::connect)
                        session.tcp_failure = TcpResetReason::connect_timeout;
                    observer->report(session, true);
                }
                session.close();
                session.done = true;
                co_return;
            }
            session.relaying = true;
            co_await session_detail::relay_pair(session);
        }
    }

    auto serve_fixed_tcp(Session& session, io::io_context& context, rules::RouteProgram const& policy,
        socks5::Request const& destination) -> capy::task<> {
        if (session.needs_source_owner(policy)) co_await session.inspect_source_owner(context, policy);
        co_await forward_tcp_destination(session, context, policy, destination, TrafficProtocol::fixed_tcp);
    }

    auto serve_transparent_tcp(Session& session, io::io_context& context, rules::RouteProgram const& policy,
        io::endpoint listener, bool tproxy, bool redirect_dns, TcpSetupObserver const* observer) -> capy::task<> {
        auto fail = [&] { session.close(); session.done = true; };
        // Corosio 0.3.14+ reports the accepted socket's kernel local endpoint
        // (including TPROXY destinations); normalize IPv4-mapped IPv6 addresses.
        auto bound = accepted_local(session.client);
        if (!bound.port()) { fail(); co_return; }
        auto original = tproxy ? std::optional(bound) : redirected_target(session.client, bound, redirect_dns);
        if (!original || !original->port() ||
            (!tproxy && *original == bound) ||
            (original->port() == listener.port() &&
                (listener.address().is_unspecified() || original->address() == listener.address()))) {
            fail();
            co_return;
        }
        socks5::Request destination;
        destination.status = socks5::Status::accepted;
        destination.port = original->port();
        bool scoped_dest = false;
        if (original->address().is_v6()) {
            scoped_dest = original->address().to_v6().scope_id() != 0;
            if (scoped_dest && !(redirect_dns && original->port() == 53 && session.ordered_tcp)) { fail(); co_return; }
            destination.address_type = 4;
            destination.address_length = 16;
            std::ranges::copy(original->address().to_v6().to_bytes(), destination.address.begin());
        } else {
            destination.address_type = 1;
            destination.address_length = 4;
            std::ranges::copy(original->address().to_v4().to_bytes(), destination.address.begin());
        }
        if (auto source = source_endpoint(session, session.network_monitor != nullptr))
            session.ingress = ingress_metadata(session.network_monitor, *source);
        if (session.needs_source_owner(policy)) co_await session.inspect_source_owner(context, policy, *original);
        co_await forward_tcp_destination(session, context, policy, destination,
            tproxy ? TrafficProtocol::tproxy : TrafficProtocol::redirect, redirect_dns, scoped_dest, observer);
    }
}
