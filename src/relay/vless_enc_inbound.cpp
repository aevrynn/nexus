module relay;
import std;
import capy;
import corosio;
import config;
import socks5;
import rules;
import vless;
import vless.server_profile;
import vless.tls_server;
import vless.encryption_config;
import vless.encryption_handshake;
import sniff.tcp;
import sniff.tcp_io;
import sniff.route_tcp;
import tls.corosio_server_handshake;
import tls.corosio_application;
import tls.byte_stream;
import tls.server_credential;
import tls.ech_server;
import websocket.stream;
import httpupgrade;
import httpupgrade.stream;
import net.socket_stream;
import net.unified_stream;
import net.finalmask_tcp;
import net.stream_datagrams;
import net.datagram_frame;
import relay.stream_relay;
import relay.vless_mux;
import xudp.server_direct;
import mux.sing_wire;
import :mux_inbound;
import :reality_tcp_server;
import :vless_xudp_routed;

namespace relay {
    namespace {
        using InSocket = net::UnifiedStreamSocket;
        using TlsConn = tls::detail::ApplicationConnection<InSocket>;

        struct EncInboundLower {
            net::SocketByteStream<InSocket>* raw = nullptr;
            websocket::VlessByteStream<InSocket>* tls = nullptr;
            std::vector<std::uint8_t> unread;
            std::size_t unread_pos = 0;
            auto cancel() noexcept -> void {
                if (tls) tls->cancel();
                else if (raw) raw->cancel();
            }
            auto read(std::span<std::uint8_t> out, tls::detail::ApplicationDeadline dl = {})
                -> capy::task<std::expected<std::size_t, tls::detail::ByteStreamError>> {
                if (unread_pos < unread.size()) {
                    auto n = std::min(out.size(), unread.size() - unread_pos);
                    std::copy_n(unread.data() + unread_pos, n, out.data());
                    unread_pos += n;
                    if (unread_pos == unread.size()) { unread.clear(); unread_pos = 0; }
                    co_return n;
                }
                if (tls) co_return co_await tls->read(out, dl);
                if (!raw) co_return std::unexpected(tls::detail::ByteStreamError::state);
                auto r = co_await raw->read(out, dl);
                if (!r) co_return std::unexpected(r.error() == std::make_error_code(std::errc::timed_out)
                    ? tls::detail::ByteStreamError::timeout : tls::detail::ByteStreamError::io);
                co_return *r;
            }
            auto send(std::span<std::uint8_t const> in, tls::detail::ApplicationDeadline dl = {}) -> capy::task<bool> {
                if (tls) co_return co_await tls->send(in, dl);
                if (!raw) co_return false;
                co_return co_await raw->send(in, dl);
            }
            auto close_output(tls::detail::ApplicationDeadline dl = {}) -> capy::task<bool> {
                if (tls) co_return co_await tls->close_output(dl);
                if (!raw) co_return false;
                co_return co_await raw->close_output(dl);
            }
        };

        using EncInStream = vless::encryption::EncryptedStream<EncInboundLower>;

        struct OwnedEncInbound {
            vless::ServerProfile value;
            std::shared_ptr<vless::encryption::ServerContext> decryption;
            std::vector<net::finalmask::TcpMaskEntry> finalmask_tcp;
            std::vector<std::string> names;
            std::optional<RealityTcpProfile> reality;
            std::optional<httpupgrade::Profile> transport;
            std::optional<config::InboundMultiplexConfig> multiplex;
            bool has_tls = false;
            mutable xudp::ServerDirect::Handover handover;
            OwnedEncInbound(vless::ServerProfile&& profile, std::shared_ptr<vless::encryption::ServerContext> dec)
                : value(std::move(profile)), decryption(std::move(dec)) {}
        };

        template<class Incoming>
        struct EncMuxStream {
            Session& session;
            Incoming* incoming;
            auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, int>> {
                auto result = co_await incoming->read(bytes);
                if (!result || session.closed) co_return std::unexpected(1);
                if (*result) session.touched = Clock::now();
                co_return *result;
            }
            auto write(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
                bool result = co_await incoming->send(bytes);
                if (result && !session.closed) session.touched = Clock::now();
                co_return result && !session.closed;
            }
            auto cancel() noexcept -> void { session.close(); }
        };

        struct EncMuxLookup {
            auto operator()(Session& session, corosio::io_context& context, std::string name, std::uint16_t port, Clock::time_point deadline) const {
                return resolve_udp_domain(session, context, std::move(name), port, deadline);
            }
        };
        using EncMuxResolver = vless_mux::Resolver<Session, EncMuxLookup>;

        template<class Incoming>
        auto sniff_vless_enc(void* context, sniff::TcpSniffer& sniffer, Clock::time_point deadline) -> capy::task<sniff::TcpReadResult> {
            auto& incoming = *static_cast<Incoming*>(context);
            std::array<std::uint8_t, 4096> buffer{};
            for (;;) {
                auto state = sniffer.limit();
                if (state.status != sniff::TcpStatus::need_more) co_return {sniff::TcpReadStop::classified, state, {}};
                if (Clock::now() >= deadline) co_return {sniff::TcpReadStop::deadline, state, {}};
                auto result = co_await incoming.read_sniff(std::span(buffer).first(std::min(buffer.size(), sniffer.remaining())), deadline);
                if (!result) {
                    if (result.error() == vless::detail::TlsInboundError::timeout) co_return {sniff::TcpReadStop::deadline, sniffer.current(), {}};
                    co_return {sniff::TcpReadStop::io_error, sniffer.current(), std::make_error_code(std::errc::io_error)};
                }
                if (!*result) co_return {sniff::TcpReadStop::eof, sniffer.finish(), {}};
                auto fed = sniffer.feed(std::span(buffer).first(*result));
                if (fed.consumed != *result) co_return {sniff::TcpReadStop::io_error, fed, std::make_error_code(std::errc::protocol_error)};
            }
        }

        template<class Incoming>
        auto serve_enc_udp(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
            Incoming& incoming, vless::TcpRequest const& request, Clock::time_point deadline) -> capy::task<> {
            auto accepted = co_await incoming.complete_dial(true, deadline);
            if (!accepted || session.closed) co_return;
            net::ProxyAddress destination;
            destination.family = request.kind == vless::AddressKind::ipv4 ? net::ProxyAddressFamily::ipv4 :
                request.kind == vless::AddressKind::ipv6 ? net::ProxyAddressFamily::ipv6 : net::ProxyAddressFamily::domain;
            bool packetaddr = request.kind == vless::AddressKind::domain && std::ranges::equal(request.address, vless::packetaddr_domain);
            if (!packetaddr) {
                destination.port = request.port;
                destination.length = static_cast<std::uint8_t>(request.address.size());
                std::ranges::copy(request.address, destination.bytes.begin());
            }
            session.begin_traffic(TrafficProtocol::vless, destination.port);
            session.select_traffic_path(ConnectPath::datagrams);
            session.relaying = true; session.touched = Clock::now();
            auto resolver = [&](std::string name, std::uint16_t port, Clock::time_point until) {
                return resolve_udp_domain(session, context, std::move(name), port, until);
            };
            auto source = source_endpoint(session, session.ordered_tcp || policy.needs_source() || session.dns_requirements().source);
            auto router = session.ordered_tcp ? ordered_datagram_router(session, context, source) : net::stream_datagrams::OrderedRouter{};
            auto framing = packetaddr ? net::DatagramFraming{.address = net::AddressWire::packetaddr} : net::DatagramFraming{.connected = true};
            net::stream_datagrams::Server state(session, context, incoming, policy, resolver, framing, destination, source, std::move(router));
            try { (void)co_await capy::when_all(net::stream_datagrams::tasks(state)); }
            catch (...) { session.close(); state.cancel(); throw; }
        }

        auto establish_enc_tls(Session& session, InSocket& client_sock, corosio::io_context& context, OwnedEncInbound const& owned,
            std::shared_ptr<memory::Budget> budget, std::uint64_t start, std::uint64_t deadline)
            -> capy::task<std::optional<tls::detail::ServerAsyncResult>> {
            if (!owned.reality) {
                auto handshake = owned.value.tls_handshake(start, deadline, budget, owned.transport ? "http/1.1" : "");
                if (!handshake) co_return std::nullopt;
                auto result = co_await tls::detail::server_handshake(client_sock, *handshake, budget);
                if (!result || session.closed) co_return std::nullopt;
                co_return std::move(*result);
            }
            co_return co_await reality_tcp::establish(session, context, *owned.reality, std::move(budget), start, deadline, owned.transport ? "http/1.1" : "");
        }

        template<class Incoming>
        auto dispatch_vless_incoming(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
            OwnedEncInbound const& owned, Incoming& incoming, Clock::time_point limit) -> capy::task<> {
            auto const& profile = owned.value;
            if (!incoming.allow_mux()) co_return;
            auto header = co_await incoming.read_header(limit);
            if (!header || session.closed) co_return;
            if (!owned.names.empty()) {
                auto const& identity = std::holds_alternative<vless::UserId>(*header) ? std::get<vless::UserId>(*header) : std::get<vless::TcpRequest>(*header).user;
                auto index = profile.user_index(identity);
                if (!index || *index >= owned.names.size() || !session.admit_principal(owned.names[*index])) co_return;
            }
            if (std::holds_alternative<vless::UserId>(*header)) {
                if (session.ordered_tcp && !session.ordered_tcp->udp) co_return;
                auto accepted = co_await incoming.complete_dial(true, limit);
                if (!accepted || session.closed) co_return;
                session.relaying = true; session.touched = Clock::now();
                EncMuxStream<Incoming> stream{session, &incoming};
                if (session.ordered_tcp) {
                    co_await vless_mux::serve_xudp_routed(session, context, policy, stream);
                    co_return;
                }
                EncMuxResolver resolver{session, context};
                auto source = source_endpoint(session, policy);
                vless_mux::Server<EncMuxStream<Incoming>, EncMuxResolver> mux(stream, resolver, policy, 0, 65535, source ? &*source : nullptr, session.auth_user,
                    session.direct_tcp_options ? &session.direct_tcp_options->binding : nullptr, vless_mux::FlowAccounting(session));
                if (auto user=owned.value.user_index(std::get<vless::UserId>(*header))) mux.enable_handover(owned.handover,*user);
                try { (void)co_await capy::when_all(vless_mux::read(session, mux), vless_mux::poll(session, mux), vless_mux::timeout(session, mux, resolver)); }
                catch (...) { mux.cancel(); }
                co_return;
            }
            auto request = std::get_if<vless::TcpRequest>(&*header);
            if (request->command == vless::TargetCommand::udp) {
                co_await serve_enc_udp(session, context, policy, incoming, *request, limit);
                co_return;
            }
            if (request->command == vless::TargetCommand::tcp && owned.multiplex && owned.multiplex->enabled &&
                request->kind == vless::AddressKind::domain &&
                mux::sing::is_mux_destination(std::string_view(reinterpret_cast<char const*>(request->address.data()), request->address.size()), request->port)) {
                auto accepted = co_await incoming.complete_dial(true, limit);
                if (!accepted || session.closed) co_return;
                co_await serve_mux_session(session, context, policy, incoming, *owned.multiplex);
                co_return;
            }
            socks5::Request target; target.status = socks5::Status::accepted; target.port = request->port;
            target.address_type = request->kind == vless::AddressKind::ipv4 ? 1 : request->kind == vless::AddressKind::ipv6 ? 4 : 3;
            target.address_length = static_cast<std::uint8_t>(request->address.size());
            std::copy(request->address.begin(), request->address.end(), target.address.begin());
            session.begin_traffic(TrafficProtocol::vless, target.port);
            if (session.ordered_tcp) {
                OrderedTcpRequest route; if (!route.prepare(session, target)) co_return;
                auto const& ordered = *session.ordered_tcp;
                sniff::TcpSniffer sniffer(ordered.sniff_max_bytes); rules::ProgramCursor cursor;
                auto branch = [&]() -> capy::task<capy::results<OrderedTcpResult>> {
                    auto result = co_await execute_ordered_tcp(session, context, ordered.program, cursor, route.input, sniffer,
                        route.candidates, route.endpoints, ordered.fallback,
                        std::min(limit, Clock::now() + ordered.sniff_timeout), limit, ordered.unknown_policy, &incoming, &sniff_vless_enc<Incoming>);
                    co_return capy::results<OrderedTcpResult>{std::make_error_code(std::errc::operation_canceled), std::move(result)};
                };
                auto [signal, result, watch] = co_await capy::when_all(branch(), watch_client_error(session));
                (void)signal; (void)watch;
                if (session.closed || result.stop != sniff::RouteTcpStop::terminal || result.code ||
                    !co_await incoming.complete_dial(true, limit)) co_return;
                sniff::TcpReplay replay(result.first_sent ? std::span<std::uint8_t const>{} : sniffer.wire());
                if (!co_await replay_ordered_tcp(session, replay, limit)) co_return;
            } else {
                auto result = co_await dial(session, context, policy, target, limit);
                if (result || session.closed || !co_await incoming.complete_dial(true, limit)) co_return;
            }
            session.relaying = true; session.touched = Clock::now();
            try {
                auto first = stream_relay::direction(session, stream_relay::upload(session, incoming));
                auto second = stream_relay::direction(session, stream_relay::download(session, incoming));
                (void)co_await capy::when_all(std::move(first), std::move(second));
            } catch (...) { session.close(); }
        }

        auto serve_enc(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
            OwnedEncInbound const& owned) -> capy::task<> {
            auto fail = [&] { session.close(); session.done = true; };
            auto limit = session.started + std::chrono::seconds(10);
            std::optional<net::finalmask::TcpMaskStream<corosio::tcp_socket>> tcp_mask;
            InSocket client_sock;
            if (!owned.finalmask_tcp.empty()) {
                tcp_mask.emplace(session.client, owned.finalmask_tcp);
                client_sock.bind(*tcp_mask);
            } else {
                client_sock.bind(session.client);
            }
            std::optional<TlsConn> tls_conn;
            std::optional<websocket::VlessByteStream<InSocket>> tls_stream;
            std::optional<net::SocketByteStream<InSocket>> raw_stream;
            EncInboundLower lower{};
            if (owned.has_tls) {
                auto ms = [](Clock::time_point time) { return std::chrono::duration_cast<std::chrono::milliseconds>(time.time_since_epoch()).count(); };
                auto start = ms(session.started), deadline = ms(limit);
                if (start < 0 || deadline <= start) { fail(); co_return; }
                auto budget = std::make_shared<memory::Budget>(8u * 1024 * 1024);
                auto established = co_await establish_enc_tls(session, client_sock, context, owned, budget, start, deadline);
                if (!established || session.closed) { fail(); co_return; }
                tls_conn.emplace(client_sock, std::move(established->records), std::move(established->unread));
                if (!established->release_unread_reservation()) { fail(); co_return; }
                tls_stream.emplace(*tls_conn);
                if (owned.transport) {
                    if (owned.transport->websocket()) {
                        auto up = co_await tls_stream->activate_websocket(*owned.transport, limit);
                        if (!up || session.closed) { fail(); co_return; }
                    } else {
                        auto up = co_await httpupgrade::accept(*tls_stream, *owned.transport, limit);
                        if (!up || session.closed || !tls_stream->prepend_owned(std::move(up->unread))) { fail(); co_return; }
                    }
                }
                lower = {nullptr, &*tls_stream};
            } else {
                raw_stream.emplace(client_sock);
                lower = {&*raw_stream, nullptr};
                if (owned.transport) {
                    auto up = co_await httpupgrade::accept(lower, *owned.transport, limit);
                    if (!up || session.closed) { fail(); co_return; }
                    lower.unread = std::move(up->unread);
                    lower.unread_pos = 0;
                }
            }

            auto state = owned.value.vless_handshake();
            if (!state || ((!session.ordered_tcp || session.ordered_tcp->udp) && !state->allow_udp())) { fail(); co_return; }
            if (owned.decryption) {
                auto enc_res = co_await vless::encryption::server_handshake(owned.decryption, lower, limit, &context);
                if (!enc_res || session.closed) { fail(); co_return; }
                auto enc_stream = std::move(*enc_res);
                vless::detail::TlsInbound<InSocket, false, EncInStream&> incoming(enc_stream, std::move(*state));
                co_await dispatch_vless_incoming(session, context, policy, owned, incoming, limit);
            } else {
                vless::detail::TlsInbound<InSocket, false, EncInboundLower&> incoming(lower, std::move(*state));
                co_await dispatch_vless_incoming(session, context, policy, owned, incoming, limit);
            }
            fail();
        }
    }

    auto make_vless_enc_inbound_factory(std::string_view certificate, std::string_view key,
        std::span<std::string const> users, std::optional<RealityInbound> reality_config,
        std::span<std::string const> names, std::optional<HttpUpgradeTransport> transport,
        std::optional<config::InboundMultiplexConfig> multiplex, InboundTlsRuntime const& tls_rt,
        std::string_view decryption, std::optional<net::finalmask::Config> finalmask)
        -> std::expected<InboundFactory, std::string> {
        std::shared_ptr<vless::encryption::ServerContext> srv_ctx;
        if (!decryption.empty() && decryption != "none") {
            auto parsed = vless::encryption::parse_server_config(decryption);
            if (!parsed || !*parsed) return std::unexpected(parsed ? "empty VLESS decryption" : "invalid VLESS decryption: " + parsed.error());
            auto created = vless::encryption::ServerContext::create(**parsed);
            if (!created) return std::unexpected("invalid VLESS decryption: " + created.error());
            srv_ctx = std::move(*created);
        }
        bool const has_tls = reality_config.has_value() || tls_rt.atomic_credential != nullptr || !certificate.empty();
        if (!srv_ctx && !has_tls) return std::unexpected("VLESS inbound requires TLS or decryption");
        if (finalmask && finalmask->has_tcp() && reality_config)
            return std::unexpected("VLESS inbound FinalMask TCP cannot be combined with REALITY");
        if (transport && !has_tls && (!srv_ctx || transport->websocket))
            return std::unexpected("VLESS WebSocket requires TLS (use HTTPUpgrade or raw TCP for zero-TLS decryption)");
        auto profile = !has_tls || reality_config ? vless::ServerProfile::load_users(users)
            : tls_rt.atomic_credential ? vless::ServerProfile::load_dynamic(std::static_pointer_cast<tls::AtomicServerCredential>(tls_rt.atomic_credential), users)
            : vless::ServerProfile::load(certificate, key, users);
        if (!profile) return std::unexpected(profile.error());
        if (has_tls && !tls_rt.alpn.empty()) profile->set_alpn(tls_rt.alpn);
        if (has_tls && !tls_rt.ech_key_file.empty()) {
            auto ech = tls::load_ech_server_keys_file(tls_rt.ech_key_file);
            if (!ech) return std::unexpected("VLESS ECH key: " + ech.error());
            profile->set_ech_keys(std::move(*ech));
        }
        auto shared = std::make_unique<OwnedEncInbound>(std::move(*profile), std::move(srv_ctx));
        shared->has_tls = has_tls;
        if (finalmask) shared->finalmask_tcp = std::move(finalmask->tcp);
        shared->multiplex = std::move(multiplex);
        shared->names.assign(names.begin(), names.end());
        if (transport) {
            std::vector<httpupgrade::Field> headers;
            headers.reserve(transport->headers.size());
            for (auto const& field : transport->headers) headers.push_back({field.name, field.value});
            auto compiled = httpupgrade::Profile::server(transport->host, transport->path, headers, transport->websocket, transport->max_early_data, transport->early_data_header_name);
            if (!compiled) return std::unexpected("invalid HTTPUpgrade server profile");
            shared->transport.emplace(std::move(*compiled));
        }
        if (reality_config) {
            auto authenticated = RealityTcpProfile::load(std::move(*reality_config));
            if (!authenticated) return std::unexpected(authenticated.error());
            shared->reality.emplace(std::move(*authenticated));
        }
        return InboundFactory([shared = std::move(shared)](Session& session, corosio::io_context& context, rules::RouteProgram const& policy) {
            return serve_enc(session, context, policy, *shared);
        });
    }
}
