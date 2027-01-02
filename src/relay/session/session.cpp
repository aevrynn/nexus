module;
#include "../../../include/nexus/protocol_proxy_request.h"
module relay;
import :session_internal;
import crypto;
import proxy.v5;
import std;
import platform.socket_fast_io;
import rules;
import relay.plugin;
import utility;
import sniff.tcp;
import sniff.route_tcp;
import net.datagram_frame;
import net.stream_relay;
import relay.stream_relay;
import capy;
import corosio;
import dns.message;
import relay.request_backend;
import relay.tun_tcp_resets;
import containers.inplace_vector;

namespace relay {
    auto Session::unavailable_transfer() -> capy::task<bool> { co_return false; }

    auto Session::upload_bytes(RelayWriter writer, bool cancel_local) -> capy::task<bool> {
        using Adapter = net::ByteRelayAdapter<io::tcp_socket, RelayWriter, RelayTouch, RelayCount>;
        return net::stream_relay::upload(Adapter{client, writer, RelayTouch{*this}, cancel_local, relay_count()});
    }

    auto Session::download_bytes(RelayReader reader, bool cancel_local) -> capy::task<bool> {
        using Adapter = net::ByteRelayAdapter<io::tcp_socket, RelayReader, RelayTouch, RelayCount>;
        return net::stream_relay::download(Adapter{client, reader, RelayTouch{*this}, cancel_local, relay_count()});
    }

    auto Session::record_physical_peer(io::endpoint const& endpoint) noexcept -> void {
        if (!endpoint.port() || endpoint.address().is_unspecified()) return;
        auto ep = traffic_endpoint(endpoint);
        if (physical_peer) *physical_peer = ep;
        if (physical_peers && !std::ranges::contains(*physical_peers, ep))
            try { physical_peers->push_back(ep); } catch (...) {}
    }
    // Candidate routes must not replace the actual connected peer used
    // by companion sockets. Only physical dialers call this helper.
    auto Session::record_physical_candidates(std::span<io::endpoint const> addresses) noexcept -> void {
        if (!physical_peers || addresses.size() < 2) return;
        try {
            for (auto const& address : addresses) {
                if (!address.port() || address.address().is_unspecified()) continue;
                auto peer = traffic_endpoint(address);
                if (!std::ranges::contains(*physical_peers, peer)) physical_peers->push_back(peer);
            }
        } catch (...) {}
    }

    auto SessionExtras::set_process_paths(ProcessPaths&& paths) -> void {
        if (paths.size() > 1) {
            process_paths = std::make_shared<ProcessPaths const>(std::move(paths));
            process_path.clear();
        } else {
            process_paths.reset();
            process_path = paths.empty() ? std::string{} : std::move(paths.front());
        }
        single_holder = paths.size() == 1 && !process_paths;
    }

    Session::Session(io::io_context& ctx) : client(ctx), target(ctx) {}
    Session::~Session() {
        end_traffic();
        if (registry) {
            auto* moved=registry->back();
            (*registry)[registry_index]=moved;
            moved->registry_index=registry_index;
            registry->pop_back(); registry=nullptr;
        }
#ifdef NEXUS_ENABLE_FAKEIP
        // Failure leaves the pool pin held, preventing unsafe reuse.
        close();
        if (fakeip_target) try { (void)fakeip_target->release(); } catch (...) {}
#endif
    }
    auto Session::close() noexcept -> void {
        bool const was_closed = closed;
        closed = true;
        if (!was_closed) stop.request_stop();
        if (cancel_dns) cancel_dns(dns_operation);
        if (tunnel) tunnel->cancel();
        client.close();
        target.close();
    }

    namespace session_detail {
        auto HandshakeReader::fill_some() -> capy::task<bool> {
            if (pos == end) {
                pos = 0;
                end = 0;
            } else if (end == buf.size()) {
                if (pos == 0) co_return false;
                auto const rem = end - pos;
                std::memmove(buf.data(), buf.data() + pos, rem);
                pos = 0;
                end = rem;
            }
            auto const space = buf.size() - end;
            if (nonblock_hint) {
                auto const res = platform::try_recv_nonblock(
                    platform::to_socket_handle(session.client.native_handle()),
                    std::as_writable_bytes(std::span(buf.data() + end, space)));
                if (res.status == platform::FastIoStatus::ok) {
                    end += res.bytes;
                    nonblock_hint = (res.bytes == space);
                    session.touched = Clock::now();
                    co_return true;
                }
                if (res.status == platform::FastIoStatus::would_block) {
                    nonblock_hint = false;
                } else {
                    co_return false;
                }
            }
            auto [error, n] = co_await session.client.read_some(
                capy::mutable_buffer(buf.data() + end, space));
            if (error || n == 0) co_return false;
            end += n;
            nonblock_hint = (n == space);
            session.touched = Clock::now();
            co_return true;
        }

        auto HandshakeReader::read_exact(std::span<std::uint8_t> dst) -> capy::task<bool> {
            while (!dst.empty()) {
                if (avail() == 0 && !co_await fill_some()) co_return false;
                auto const take = std::min(dst.size(), avail());
                std::memcpy(dst.data(), buf.data() + pos, take);
                pos += take;
                dst = dst.subspan(take);
            }
            co_return true;
        }

        auto HandshakeReader::read_byte(std::uint8_t& out) -> capy::task<bool> {
            if (avail() == 0 && !co_await fill_some()) co_return false;
            out = buf[pos++];
            co_return true;
        }

        auto read_exact(io::tcp_socket& socket, std::span<std::uint8_t> buffer,
                        Session& session) -> capy::task<bool> {
            while (!buffer.empty()) {
                if (session.closed) co_return false;
                auto const res = platform::try_recv_nonblock(
                    platform::to_socket_handle(socket.native_handle()),
                    std::as_writable_bytes(buffer));
                if (res.status == platform::FastIoStatus::ok) {
                    session.touched = Clock::now();
                    buffer = buffer.subspan(res.bytes);
                    continue;
                }
                if (res.status != platform::FastIoStatus::would_block) co_return false;
                auto [error, n] = co_await socket.read_some(capy::mutable_buffer(buffer.data(), buffer.size()));
                if (error || n == 0 || session.closed) co_return false;
                session.touched = Clock::now();
                buffer = buffer.subspan(n);
            }
            co_return true;
        }

        auto write_all(io::tcp_socket& socket, std::span<std::uint8_t const> buffer,
                       Session& session,std::optional<bool> payload_direction) -> capy::task<bool> {
            while (!buffer.empty()) {
                if (session.closed) co_return false;
                auto const res = platform::try_send_nonblock(
                    platform::to_socket_handle(socket.native_handle()),
                    std::as_bytes(buffer));
                if (res.status == platform::FastIoStatus::ok) {
                    if (payload_direction) session.count_traffic(*payload_direction, res.bytes);
                    session.touched = Clock::now();
                    buffer = buffer.subspan(res.bytes);
                    continue;
                }
                if (res.status != platform::FastIoStatus::would_block) co_return false;
                auto [error, n] = co_await socket.write_some(capy::const_buffer(buffer.data(), buffer.size()));
                if (payload_direction && n) session.count_traffic(*payload_direction,n);
                if (error || n == 0 || session.closed) co_return false;
                session.touched = Clock::now();
                buffer = buffer.subspan(n);
            }
            co_return true;
        }

        auto reply(plugin::ProxyRequest const& request, Session& session, std::uint8_t code,
                   io::endpoint endpoint) -> capy::task<bool> {
            nx_socket_address bound{};
            if (endpoint.port()) {
                auto const address = endpoint.address();
                bound.port = endpoint.port();
                if (address.is_v4()) {
                    bound.ip.family = 4;
                    std::ranges::copy(address.to_v4().to_bytes(), bound.ip.bytes);
                } else {
                    bound.ip.family = 6;
                    auto ipv6 = address.to_v6();
                    bound.scope_id = ipv6.scope_id();
                    std::ranges::copy(ipv6.to_bytes(), bound.ip.bytes);
                }
            }
            plugin::ControlBuffer<32> buffer(request.reply_capacity);
            auto const count = request.reply(code, bound.port ? &bound : nullptr, buffer.get(), request.reply_capacity);
            if (!count || count > request.reply_capacity) co_return false;
            co_return co_await write_all(session.client, {buffer.get(), count}, session);
        }

        namespace {
            auto relay_direction(Session& session, bool upstream) -> capy::task<capy::results<>> {
            try {
                if (session.meters_principal_bytes()) {
                    PrincipalClientStream client{session};
                    auto operation=upstream ? stream_relay::upload(session,client) : stream_relay::download(session,client);
                    co_return co_await stream_relay::direction(session,std::move(operation));
                }
                bool ok = false;
                if (session.tunnel) {
                    ok = upstream ? co_await session.tunnel->upload() : co_await session.tunnel->download();
                } else {
                    ok = co_await relay_direct(session, upstream);
                }
                if (ok) {
                    session.mark_half_closed();
                    co_return capy::results<>{};
                }
                session.close();
                co_return capy::results<>{std::make_error_code(std::errc::io_error)};
            } catch (...) {
                session.close();
                throw;
            }
        }
        }

        auto relay_pair(Session& session) -> capy::task<> {
            try {
                (void)co_await capy::when_all(relay_direction(session,true),relay_direction(session,false));
            } catch (...) {
                session.close();
                session.done=true;
                throw;
            }
            session.close();
            session.done=true;
        }

        auto ordered_connect(Session& session,io::io_context& context,net::ProxyAddress const& request,
            std::span<std::uint8_t const> prefix,ConnectReply response,bool redirect_dns,bool dns_hijack_only,
            TcpSetupObserver const* observer, plugin::ProxyRequest const* request_api) -> capy::task<> {
            auto fail=[&] {session.close();session.done=true;};
            OrderedTcpRequest owner;
            if(!owner.prepare(session,request)) {
                if (observer) observer->report(session, true);
                fail();co_return;
            }
            if (dns_hijack_only) owner.input.reverse_domain.reset();
            owner.input.dns_hijack_tcp=redirect_dns;
            auto const& policy=*session.ordered_tcp;
            sniff::TcpSniffer sniffer(policy.sniff_max_bytes);
            sniff::TcpPrefetch prefetch;
            if(!prefetch.feed(sniffer,prefix)) {fail();co_return;}
            rules::ProgramCursor cursor;
            auto sniff_deadline=std::min(session.handshake_deadline,Clock::now()+policy.sniff_timeout);
            auto branch=[&]() -> capy::task<capy::results<OrderedTcpResult>> {
                OrderedTcpResult result;
                if (dns_hijack_only) {
                    owner.input.route_mode=session.active_route_mode();
                    auto deadline=session.handshake_deadline, sniff_limit=sniff_deadline;
                    for (;;) {
                        if (session.closed) { result={sniff::RouteTcpStop::canceled}; break; }
                        if (Clock::now()>=deadline) { result={sniff::RouteTcpStop::io_error,6}; break; }
                        std::optional<std::span<std::uint16_t const>> skip_ports;
                        if (policy.sniff_skip_ports) skip_ports = *policy.sniff_skip_ports;
                        auto step=co_await sniff::run_tcp_route(policy.program,cursor,owner.input,session.client,sniffer,
                            sniff_limit,true,policy.unknown_policy,skip_ports);
                        if (session.closed) { result={sniff::RouteTcpStop::canceled}; break; }
                        if (step.stop==sniff::RouteTcpStop::options) {
                            if (auto timeout=step.step->action.connect_timeout_ms) {
                                deadline=std::min(deadline,session.started+std::chrono::milliseconds(timeout));
                                sniff_limit=std::min(sniff_limit,deadline);
                            }
                            if (!cursor.complete(*step.step)) { result={sniff::RouteTcpStop::state_error}; break; }
                            continue;
                        }
                        if (step.stop==sniff::RouteTcpStop::terminal &&
                            step.step->action.kind==rules::ProgramActionKind::hijack_dns) {
                            if (auto timeout=step.step->action.connect_timeout_ms)
                                deadline=std::min(deadline,session.started+std::chrono::milliseconds(timeout));
                            result=Clock::now()>=deadline
                                ? OrderedTcpResult{sniff::RouteTcpStop::io_error,6}
                                : OrderedTcpResult{.stop=sniff::RouteTcpStop::terminal,.code=0,.deadline=deadline,.dns_hijacked=true};
                        } else {
                            result={sniff::RouteTcpStop::terminal,2};
                        }
                        break;
                    }
                } else {
                    result=co_await execute_ordered_tcp(session,context,policy.program,cursor,owner.input,sniffer,
                        owner.candidates,owner.endpoints,policy.fallback,sniff_deadline,session.handshake_deadline,policy.unknown_policy);
                }
                co_return capy::results<OrderedTcpResult>{std::make_error_code(std::errc::operation_canceled),std::move(result)};
            };
            auto [signal,result,watch]=co_await capy::when_all(branch(),watch_client_error(session));
            (void)signal;(void)watch;
            if(session.closed) {
                // A server deadline can close the socket while the read and
                // dial branches are suspended. Preserve the executor's reason.
                if (observer && (session.tcp_failure == TcpResetReason::connect_timeout ||
                                 session.tcp_failure == TcpResetReason::resolve_timeout))
                    owner.report_failure(observer, session, sniffer, cursor, true);
                fail();co_return;
            }
            if (result.dns_hijacked) {
                co_await serve_redirect_dns(session,context,sniffer.wire(),result.deadline);
                fail();
                co_return;
            }
            if (dns_hijack_only) { fail(); co_return; }
            auto code=result.stop==sniff::RouteTcpStop::terminal ? result.code : std::uint8_t{1};
            if(code) {
                if (!result.reject_drop) {
                    if (observer) {
                        session.tcp_failure = result.failure_reason(session.tcp_failure);
                        owner.report_failure(observer, session, sniffer, cursor, true);
                    }
                    if (response==ConnectReply::http) {
                        auto text=code==2 ? "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 10\r\n\r\nForbidden\n" :
                            "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 12\r\n\r\nBad Gateway\n";
                        auto bytes=std::span(reinterpret_cast<std::uint8_t const*>(text),std::strlen(text));
                        (void)co_await write_all(session.client,bytes,session);
                    } else if (response==ConnectReply::plugin) {
                        (void)co_await reply(*request_api,session,code);
                    } else if (code==2 && session.client.is_open()) {
                        (void)session.client.set_option(io::socket_option::linger(true, 0));
                    }
                }
                fail();co_return;
            }
            if (response==ConnectReply::http) {
                constexpr std::string_view text="HTTP/1.1 200 Connection Established\r\n\r\n";
                if(!co_await write_all(session.client,{reinterpret_cast<std::uint8_t const*>(text.data()),text.size()},session)){fail();co_return;}
            } else if (response==ConnectReply::plugin &&
                !co_await reply(*request_api,session,0,session.tunnel ? io::endpoint{} : session.target.local_endpoint())) {
                fail();co_return;
            }
            auto replay_head=result.first_sent ? std::span<std::uint8_t const>{} : sniffer.wire();
            auto replay_tail=prefetch.tail();
            bool replayed;
            if (!session.tunnel && session.direct_shaping_pending() && (!replay_head.empty() || !replay_tail.empty())) {
                replayed = co_await replay_shaped_direct(session,replay_head,replay_tail,session.handshake_deadline);
            } else {
                sniff::TcpReplay replay(replay_head,replay_tail);
                replayed = co_await replay_ordered_tcp(session,replay,session.handshake_deadline);
            }
            if (!replayed) {
                if (observer && !session.closed) {
                    session.tcp_failure = TcpResetReason::replay;
                    owner.report_failure(observer, session, sniffer, cursor, true);
                }
                fail();co_return;
            }
            session.relaying=true;
            co_await relay_pair(session);
        }

        namespace {
            [[gnu::noinline]] auto proxy_admit(Session& session, io::io_context& context,
                rules::RouteProgram const& policy, std::optional<Credentials> const& credentials,
                HandshakeReader& reader, plugin::ProxyRequest const& request_api, ProxyTraffic traffic) -> capy::task<bool> {
                auto fail = [&] { session.close(); session.done = true; };
                auto request = co_await read_proxy_request(request_api, reader, credentials);
                if (!request) { fail(); co_return false; }
                auto family = request->family == 4 && request->length == 4 ? net::ProxyAddressFamily::ipv4 :
                    request->family == 6 && request->length == 16 ? net::ProxyAddressFamily::ipv6 :
                    net::ProxyAddressFamily::domain;
                if (family == net::ProxyAddressFamily::domain && (request->family || !request->length)) {
                    fail(); co_return false;
                }
                net::ProxyAddress target;
                target.family = family;
                target.length = request->length;
                target.port = request->port;
                std::copy_n(request->host, request->length, target.bytes.begin());
                if (request->network == NX_UDP) {
                    if (session.ordered_tcp && !session.ordered_tcp->udp) {
                        (void)co_await reply(request_api, session, NX_PROXY_COMMAND_UNSUPPORTED);
                        fail(); co_return false;
                    }
                    co_await udp_associate(session, context, policy, target, request_api, traffic.udp);
                    co_return false;
                }
                if (request->network != NX_TCP) { fail(); co_return false; }
                session.begin_traffic(traffic.tcp, target.port);
                auto tail = reader.tail();
                if (session.ordered_tcp) {
                    co_await ordered_connect(session, context, target, tail, ConnectReply::plugin, false, false, nullptr, &request_api);
                    co_return false;
                }
                bool first_sent = false;
                auto code = co_await dial(session, context, policy, target, Clock::time_point::max(), tail, &first_sent);
                if (code != 0) {
                    (void)co_await reply(request_api, session, code);
                    fail(); co_return false;
                }
                if (!co_await reply(request_api, session, 0, session.tunnel ? io::endpoint{} : session.target.local_endpoint())) { fail(); co_return false; }
                if (!first_sent && !tail.empty()) {
                    if (session.meters_principal_bytes()) {
                        if (!co_await write_principal_payload(session, true, tail)) { fail(); co_return false; }
                    } else {
                        auto sent = session.tunnel ? co_await session.tunnel->send(tail) : co_await write_all(session.target, tail, session, true);
                        if (!sent) { fail(); co_return false; }
                        if (session.tunnel) session.count_traffic(true, tail.size());
                    }
                }
                co_return true;
            }

            [[gnu::noinline]] auto handshake_admit(Session& session, io::io_context& context,
                rules::RouteProgram const& policy, ProxyHandshake mode,
                std::optional<Credentials> const& credentials, plugin::ProxyRequest const* request_api,
                ProxyTraffic traffic) -> capy::task<bool> {
                HandshakeReader reader{session};
                utility::scope_exit wipe{[&]() noexcept { if (credentials) crypto::cleanse(reader.buf); }};
                if (mode == ProxyHandshake::plugin && request_api)
                    co_return co_await proxy_admit(session, context, policy, credentials, reader, *request_api, traffic);
                std::uint8_t first = 0;
                if (!co_await reader.read_byte(first)) {
                    session.close(); session.done = true; co_return false;
                }
                if (mode == ProxyHandshake::mixed && request_api && request_api->matches(first) == 1) {
                    --reader.pos;
                    co_return co_await proxy_admit(session, context, policy, credentials, reader, *request_api, traffic);
                }
                if (mode != ProxyHandshake::plugin && first > 0x20 && first < 0x7f) {
                    co_await http_handshake(session,context,policy,first,credentials,reader.tail());
                    co_return false;
                }
                session.close(); session.done = true;
                co_return false;
            }
        }
    }

    auto handshake(Session& session, io::io_context& context,
                       rules::RouteProgram const& policy, ProxyHandshake mode, std::optional<Credentials> const& credentials,
                       plugin::ProxyRequest const* request_api, ProxyTraffic traffic) -> capy::task<> {
            if (co_await session_detail::handshake_admit(session, context, policy, mode, credentials, request_api, traffic)) {
                session.relaying = true;
                co_await session_detail::relay_pair(session);
            }
        }
}
