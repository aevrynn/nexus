module relay;
import std;
import utility;
import capy;
import corosio;
import rules;
import config;
import socks5;
import sniff.tcp;
import sniff.tcp_io;
import sniff.route_tcp;
import tls.byte_stream;
import relay.plugin;
import net.stream_datagrams;
import net.datagram_frame;
import :stream_datagrams;
import mux.sing_wire;
import relay.stream_relay;
import :types;
import :route_interface;
import :session_interface;
import :traffic_interface;
import :internal_decls;
import :mux_inbound;
import :stream_admission;

namespace relay::admission {
    auto Incoming::read_request(Deadline deadline, std::string_view alpn)
        -> capy::task<std::optional<plugin::AdmissionResult>> {
        if (std::exchange(started_, true)) co_return std::nullopt;
        auto const& policy = profile_.policy;
        auto const& api = *policy.api;
        auto const capacity = std::max<std::size_t>(api.max_header, local_capacity);
        std::array<std::uint64_t, 4> local{};
        std::unique_ptr<std::uint64_t[]> large;
        if (api.words > local.size()) large = std::make_unique<std::uint64_t[]>(api.words);
        auto* scratch = large ? large.get() : api.words ? local.data() : nullptr;
        bool committed = false;
        utility::scope_exit cleanup{[&]() noexcept {
            if (scratch) utility::secure_zero(scratch, sizeof(*scratch) * api.words);
            if (!committed) { clear(); cancel(); }
        }};
        plugin::AdmissionResult result{};
        bool eof = false;
        for (;;) {
            if (deadline && Clock::now() >= *deadline) co_return std::nullopt;
            result.principal = result.fallback = plugin::no_index;
            result.count = result.consumed = 0;
            auto rc = api.step(policy.listener.get(), scratch, prefix_.get(), capacity,
                               end_, eof, {alpn.data(), alpn.size()}, &result);
            if (rc == plugin::append_prefix) {
                if (eof || result.count <= end_ || result.count > capacity || end_ >= api.max_header)
                    co_return std::nullopt;
                Bytes input{prefix_.get() + end_, result.count - end_};
                auto n = co_await ops_->read(stream_, input, deadline, false);
                if (!n || *n > input.size()) co_return std::nullopt;
                end_ += *n;
                eof = !*n;
                continue;
            }
            if (rc == plugin::replay_prefix) {
                if (!end_ || profile_.http_tunnel || profile_.transport || result.consumed || result.count ||
                    (result.fallback >= profile_.overrides.size() &&
                     (result.fallback != plugin::default_backend || !profile_.fallback))) co_return std::nullopt;
                committed = true;
                co_return result;
            }
            auto const& d = result.target;
            if (rc != plugin::admit || result.count || result.fallback != plugin::no_index ||
                result.principal >= profile_.names.size() || !result.consumed ||
                result.consumed > end_ || result.consumed > api.max_header ||
                !(d.network == plugin::network_tcp ? d.port != 0 : d.network == plugin::network_udp && policy.datagrams) ||
                !(d.family == 4 ? d.length == 4 : d.family == 6 ? d.length == 16 : !d.family && d.length))
                co_return std::nullopt;
            begin_ = result.consumed;
            utility::secure_zero(prefix_.get(), begin_);
            if (begin_ == end_) begin_ = end_ = 0;
            committed = true;
            co_return result;
        }
    }

    namespace {
        auto sniff_plaintext(void* context, sniff::TcpSniffer& sniffer, Clock::time_point deadline)
            -> capy::task<sniff::TcpReadResult> {
            auto& incoming = *static_cast<Incoming*>(context);
            std::array<std::uint8_t, 4096> buffer{};
            for (;;) {
                auto state = sniffer.limit();
                if (state.status != sniff::TcpStatus::need_more) co_return {sniff::TcpReadStop::classified, state, {}};
                if (Clock::now() >= deadline) co_return {sniff::TcpReadStop::deadline, state, {}};
                auto bytes = std::span(buffer).first(std::min(buffer.size(), sniffer.remaining()));
                auto result = co_await incoming.read_sniff(bytes, deadline);
                if (!result) {
                    if (result.error() == tls::detail::ByteStreamError::timeout)
                        co_return {sniff::TcpReadStop::deadline, sniffer.current(), {}};
                    co_return {sniff::TcpReadStop::io_error, sniffer.current(), std::make_error_code(std::errc::io_error)};
                }
                if (!*result) co_return {sniff::TcpReadStop::eof, sniffer.finish(), {}};
                auto accepted = sniffer.feed(std::span(buffer).first(*result));
                if (accepted.consumed != *result)
                    co_return {sniff::TcpReadStop::io_error, accepted, std::make_error_code(std::errc::protocol_error)};
            }
        }
        auto serve_ordered_tcp(Session& session, corosio::io_context& context, socks5::Request const& target,
                               Incoming& incoming) -> capy::task<bool> {
            if (session.transport_owner)
                co_return co_await route_ordered_stream_tcp(session, context, target, &incoming, &sniff_plaintext);
            auto branch = [&]() -> capy::task<capy::results<bool>> {
                auto connected = co_await route_ordered_stream_tcp(session, context, target, &incoming, &sniff_plaintext);
                co_return capy::results<bool>{std::make_error_code(std::errc::operation_canceled), connected};
            };
            auto [signal, connected, watch] = co_await capy::when_all(branch(), watch_client_error(session));
            (void)signal;
            (void)watch;
            co_return connected;
        }
    }

    static auto dial_fallback_backend(
        Session& session, corosio::io_context& context,
        config::FallbackTarget const& target, Clock::time_point deadline) -> capy::task<bool> {
        auto const connect_limit = std::min(deadline, Clock::now() + std::chrono::seconds(5));
        if (Clock::now() >= connect_limit || session.closed) co_return false;
        DnsSlot slot;
        auto eps = co_await resolve_local_owned(session, context, slot, target.host, target.port, connect_limit);
        if (!eps || eps->empty() || session.closed) co_return false;
        auto [err, connected_ep] = co_await corosio::timeout(
            corosio::connect(session.target, std::move(*eps), [](std::error_code const&, corosio::endpoint const& ep) noexcept {
                return ep.port() != 0 && !ep.address().is_unspecified();
            }),
            connect_limit);
        (void)connected_ep;
        co_return !err && !session.closed;
    }

    auto serve_stream(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        Profile const& profile, Incoming& incoming, Clock::time_point deadline,
        plugin::AdmissionResult const& accepted)
        -> capy::task<> {
        if (session.closed) co_return;
        auto abort_backend = [&]() noexcept {
            (void)session.target.set_option(corosio::socket_option::linger(true, 0));
            incoming.cancel();
            session.target.close();
        };
        std::optional<std::stop_callback<decltype(abort_backend)>> on_stop;
        if (accepted.fallback != plugin::no_index) {
            // Only plain TLS can select a validated fallback. Replay the original
            // bytes once, before reading again. No principal is admitted here.
            auto const& target = accepted.fallback == plugin::default_backend
                ? *profile.fallback : profile.overrides[accepted.fallback];
            if (!co_await dial_fallback_backend(session, context, target, deadline)) co_return;
            session.relaying = true;
            session.touched = Clock::now();
            session.lifetime_deadline = session.started + std::chrono::minutes(10);
            on_stop.emplace(session.stop.get_token(), abort_backend);
            auto prefix = incoming.buffered_prefix();
            auto [ec, n] = co_await capy::write(session.target, capy::const_buffer(prefix.data(), prefix.size()));
            incoming.discard_prefix();
            if (ec || n != prefix.size() || session.closed) co_return;
        } else {
            if (accepted.principal >= profile.names.size() ||
                !session.admit_principal(profile.names[accepted.principal])) co_return;
            if (accepted.target.network == plugin::network_udp) {
                if (session.ordered_tcp && !session.ordered_tcp->udp) co_return;
                session.begin_traffic(profile.udp, 0);
                session.select_traffic_path(ConnectPath::datagrams);
                session.relaying = true; session.touched = Clock::now();
                UdpDomainResolver resolver{session, context};
                auto source = source_endpoint(session, session.ordered_tcp || policy.needs_source() || session.dns_requirements().source);
                auto router = session.ordered_tcp ? ordered_datagram_router(session, context, source)
                                                  : net::stream_datagrams::OrderedRouter{};
                net::stream_datagrams::Server state(session, context, incoming, policy, resolver,
                    profile.policy.framing, net::ProxyAddress{}, source, std::move(router));
                try { (void)co_await net::stream_datagrams::run(state); }
                catch (...) { session.close(); state.cancel(); throw; }
                co_return;
            }
            auto const& destination = accepted.target;
            if (profile.multiplex && profile.multiplex->enabled && destination.family == 0 &&
                mux::sing::is_mux_destination(
                    std::string_view(reinterpret_cast<char const*>(destination.host), destination.length),
                    destination.port)) {
                co_await serve_mux_session(session, context, policy, incoming, *profile.multiplex, {profile.tcp, profile.udp});
                co_return;
            }
            socks5::Request target; target.status = socks5::Status::accepted;
            target.address_type = destination.family == 4 ? 1
                                : destination.family == 6 ? 4 : 3;
            target.address_length = destination.length; target.port = destination.port;
            std::copy_n(destination.host, destination.length, target.address.begin());
            session.begin_traffic(profile.tcp, target.port);
            if (session.ordered_tcp) {
                session.handshake_deadline = deadline;
                if (!co_await serve_ordered_tcp(session, context, target, incoming)) co_return;
            } else {
                auto dialed = session.transport_owner
                    ? co_await dial_destination(session, context, policy, target, deadline)
                    : co_await dial(session, context, policy, target);
                if (dialed || session.closed) co_return;
            }
        }
        session.relaying = true;
        session.touched = Clock::now();
        try {
            (void)co_await capy::when_all(
                stream_relay::direction(session, stream_relay::upload(session, incoming)),
                stream_relay::direction(session, stream_relay::download(session, incoming)));
        } catch (...) { session.close(); throw; }
    }
}
