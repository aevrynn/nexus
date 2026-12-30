// Executor-local streams. Only integer handles and leased buffers cross the ABI.
module relay:plugin_tcp;
import :types;
import :session_interface;
import :route_interface;
import :traffic_interface;
import :tunnel_facade;
import :internal_decls;
import :server_interface;
import sniff.tcp;
import sniff.tcp_io;
import net.datagram_frame;
import socks5;
import rules;
import proxy.v4;
import std;
import capy;
import corosio;
import :physical_dial;
import platform.socket_options;
import relay.plugin;
import relay.plugin_udp;
import relay.session_quota;
#ifdef NEXUS_PLUGIN_TLS
import :probe_wire;
import net.unified_stream;
import tls.profiles;
import tls.client_handshake_io;
import tls.corosio_client;
import tls.byte_stream;
import tls.encrypted_extensions;
import :transport_helpers;
#endif

namespace relay::plugin_worker {
    struct Scope;
    inline thread_local Scope* active_scope = nullptr;
    struct ScopeGuard {
        Scope* previous;
        explicit ScopeGuard(Scope* current) noexcept : previous(std::exchange(active_scope, current)) {}
        ScopeGuard(ScopeGuard const&) = delete;
        ~ScopeGuard() { active_scope = previous; }
    };
}

namespace relay::plugin::tcp {
    enum class Kind { accept, dial, route, carrier, read, write, finish };

    inline auto endpoint(SocketAddress const& addr) -> std::optional<corosio::endpoint> {
        if (addr.ip.family == 4 && !addr.scope_id) {
            corosio::ipv4_address::bytes_type bytes;
            std::copy_n(addr.ip.bytes, 4, bytes.begin());
            return corosio::endpoint(corosio::ipv4_address(bytes), addr.port);
        }
        if (addr.ip.family != 6) return {};
        corosio::ipv6_address::bytes_type bytes;
        std::copy_n(addr.ip.bytes, 16, bytes.begin());
        return corosio::endpoint(corosio::ipv6_address(bytes, addr.scope_id), addr.port);
    }

#ifdef NEXUS_PLUGIN_TLS
    // All adapters borrow the previous layer. Keep their addresses stable
    // until both the reader and the writer have released their channel.
    struct SecureStream {
        using Socket = net::UnifiedStreamSocket;
        std::optional<probe_detail::ProxyLowerStream> lower;
        Socket socket;
        std::optional<tls::detail::ClientConnection<Socket>> client;
        std::optional<tls::detail::ByteStream<Socket>> stream;

        auto start(Session& s, tls::ShapedClientProfile const& profile, udp::Deadline deadline)
            -> capy::task<std::error_code> {
            if (s.direct_shaping_pending()) co_return std::make_error_code(
                Clock::now() >= deadline ? std::errc::timed_out : std::errc::invalid_argument);
            if (s.tunnel) socket.bind(lower.emplace(s.tunnel));
            else socket.bind(s.target);
            if (auto ec = transport_detail::prepare_client(client, socket, profile, deadline)) co_return ec;
            auto result = co_await client->start();
            if (!result || s.closed || !client->application()) {
                if (Clock::now() >= deadline || (!result && result.error() == tls::detail::AsyncHandshakeError::timeout))
                    co_return std::make_error_code(std::errc::timed_out);
                co_return std::make_error_code(std::errc::protocol_error);
            }
#ifdef NEXUS_ENABLE_KTLS
            if (!s.tunnel) (void)client->application()->try_enable_ktls();
#endif
            stream.emplace(*client->application());
            co_return std::error_code{};
        }
    };
#endif

    struct Channel {
        std::optional<SessionQuota::Lease> quota;
        std::unique_ptr<Session> routed;
#ifdef NEXUS_PLUGIN_TLS
        std::unique_ptr<SecureStream> secure;
        auto encrypted() const noexcept -> bool { return bool(secure); }
#else
        auto encrypted() const noexcept -> bool { return false; }
#endif
        std::variant<std::monostate, corosio::tcp_socket, corosio::tcp_acceptor> io;
        std::uint64_t reader = 0, writer = 0;
        bool half_closed = false, reuse_failed = false;
        Clock::time_point expires{};
        TcpRetire retire = nullptr;
        void* retire_user = nullptr;
        auto reusable() const noexcept -> bool {
            return !reader && !writer && !half_closed && !reuse_failed &&
                (routed ? !routed->closed : std::holds_alternative<corosio::tcp_socket>(io));
        }
        std::vector<capy::mutable_buffer> read_cache, write_cache;
        auto cache(Kind k) noexcept -> std::vector<capy::mutable_buffer>& {
            return k == Kind::write ? write_cache : read_cache;
        }
        explicit Channel(SessionQuota::Lease lease) : quota(std::move(lease)) {}
        template<class Socket>
        Channel(SessionQuota::Lease lease, Socket&& socket)
            : quota(std::move(lease)), io(std::forward<Socket>(socket)) {}
        ~Channel() { if (routed) routed->close(); }
        auto socket() noexcept {
            return routed ? &routed->target : std::get_if<corosio::tcp_socket>(&io);
        }
        auto listener() noexcept { return std::get_if<corosio::tcp_acceptor>(&io); }
        auto pending(Kind k) noexcept -> std::uint64_t& { return k == Kind::write || k == Kind::finish ? writer : reader; }
    };

    struct Registry {
        std::map<std::uint64_t, std::shared_ptr<Channel>> channels;
        // Transfer map nodes, never copy a socket or allocate on reacquisition.
        decltype(channels) idle;
        Clock::time_point earliest = Clock::time_point::max();
        std::uint64_t next = 1;

        auto park(std::uint64_t id, std::uint32_t ms, TcpRetire retire, void* user) noexcept -> std::uint64_t {
            auto it = channels.find(id);
            if (!ms || it == channels.end() || !it->second->reusable()) return 0;
            auto deadline = Clock::now() + std::chrono::milliseconds(ms);
            it->second->expires = deadline;
            it->second->retire = retire;
            it->second->retire_user = user;
            earliest = std::min(earliest, deadline);
            idle.insert(idle.end(), channels.extract(it));
            return id;
        }
        static auto retire(decltype(idle)::node_type node) noexcept -> void {
            auto done = node.mapped()->retire;
            auto user = node.mapped()->retire_user;
            auto ticket = node.key();
            node.mapped().reset();
            if (done) {
                plugin_worker::ScopeGuard guard(nullptr);
                done(user, ticket);
            }
        }
        auto discard(std::uint64_t ticket) noexcept -> bool {
            auto node = idle.extract(ticket);
            if (!node) return false;
            retire(std::move(node));
            return true;
        }
        auto resume(std::uint64_t ticket) noexcept -> std::uint64_t {
            auto node = idle.extract(ticket);
            if (!node) return 0;
            if (!next || !node.mapped()->reusable() || node.mapped()->expires <= Clock::now()) {
                retire(std::move(node));
                return 0;
            }
            node.mapped()->retire = nullptr;
            node.mapped()->retire_user = nullptr;
            node.key() = next;
            channels.insert(channels.end(), std::move(node));
            return next++;
        }
        auto reap(Clock::time_point now) noexcept -> void {
            if (now < earliest) return;
            earliest = Clock::time_point::max();
            for (auto it = idle.begin(); it != idle.end();) {
                if (it->second->expires <= now) retire(idle.extract(it++));
                else {
                    earliest = std::min(earliest, it->second->expires);
                    ++it;
                }
            }
        }
        auto find(std::uint64_t id) const noexcept -> std::shared_ptr<Channel> const* {
            auto it = channels.find(id);
            return it == channels.end() ? nullptr : &it->second;
        }
        auto insert(std::shared_ptr<Channel> ch) -> std::uint64_t {
            if (!next) return 0;
            channels.emplace(next, std::move(ch));
            return next++;
        }
        auto alpn(std::uint64_t id) const noexcept -> std::optional<Input> {
#ifdef NEXUS_PLUGIN_TLS
            auto ch = find(id);
            if (!ch || !(*ch)->secure || (*ch)->routed->closed) return {};
            auto ext = (*ch)->secure->client->negotiated();
            if (!ext) return {};
            return ext->alpn ? Input(*ext->alpn) : Input{};
#else
            (void)id;
            return {};
#endif
        }
        auto shutdown(std::uint64_t id) noexcept -> bool {
            auto ch = find(id);
            if (!ch || (*ch)->writer || (*ch)->half_closed || !(*ch)->socket()) return false;
            if ((*ch)->encrypted() || ((*ch)->routed && (*ch)->routed->tunnel)) return false;
            if ((*ch)->socket()->shutdown(corosio::shutdown_send)) return false;
            (*ch)->half_closed = true;
            return true;
        }
    };

    struct Operation {
        Kind kind;
        TcpDone done;
        std::uint64_t handle;
        std::shared_ptr<Channel> channel;
        std::shared_ptr<Channel> result;
        udp::Pool::Pins pins;
        std::size_t bytes = 0;
        bool shaped = false, exact = false;
        std::optional<corosio::endpoint> peer;
        std::unique_ptr<socks5::Request> request;
        // A single block is inline. Extra descriptors are only needed for
        // scatter/gather. No payload is copied into the coroutine frame.
        capy::mutable_buffer first;
        std::vector<capy::mutable_buffer> batch;

        Operation(Kind kind, TcpDone done, std::uint64_t handle) : kind(kind), done(done), handle(handle) {}
        auto opening() const noexcept -> bool {
            return kind == Kind::dial || kind == Kind::accept || kind == Kind::route || kind == Kind::carrier;
        }

        auto prepare(udp::Pool& pool, std::span<BlockLease const> views) -> bool {
            if (!pool.pin(views, nullptr, kind == Kind::write, pins)) return false;
            if (views.size() > 1) {
                batch = std::move(channel->cache(kind));
                batch.clear();
                batch.reserve(views.size());
            }
            for (auto const& v : views) {
                auto const& b = v.buffer;
                auto data = b.base + b.offset;
                auto part = kind == Kind::write ? capy::mutable_buffer(data, b.length) :
                    capy::mutable_buffer(data + b.length, b.capacity - b.offset - b.length);
                if (views.size() == 1) first = part;
                else batch.push_back(part);
            }
            return true;
        }

        auto release_views() noexcept -> void {
            pins.clear();
            // TCP completions publish only a byte count. Return descriptor
            // memory before re-entering the plugin so immediate resubmission
            // can reuse it even when the next batch is submitted in done().
            if (channel && !batch.empty()) channel->cache(kind) = std::move(batch);
        }

        auto set_target(RouteTarget const& target) -> bool {
            if (target.network != network_tcp || !target.port ||
                (target.family != 4 && target.family != 6 && target.family != 0)) return false;
            net::ProxyAddress a{};
            a.family = target.family == 4 ? net::ProxyAddressFamily::ipv4 :
                       target.family == 6 ? net::ProxyAddressFamily::ipv6 : net::ProxyAddressFamily::domain;
            a.length = target.length;
            a.port = target.port;
            std::copy_n(target.host, a.length, a.bytes.begin());
            if (!net::valid_proxy_address(a)) return false;
            request = std::make_unique<socks5::Request>();
            request->status = socks5::Status::accepted;
            request->command = 1;
            request->address_type = target.family == 4 ? 1 : target.family == 6 ? 4 : 3;
            request->port = target.port;
            request->address_length = a.length;
            std::copy_n(a.bytes.begin(), a.length, request->address.begin());
            return true;
        }

        // A plugin dial has no inbound bytes until it receives a stream.
        static auto no_payload(void*, sniff::TcpSniffer& in, Clock::time_point)
            -> capy::task<sniff::TcpReadResult> {
            co_return {sniff::TcpReadStop::eof, in.finish(), {}};
        }

        auto connect_route(Server& owner, Profile const& origin, udp::Deadline deadline) -> capy::task<capy::results<>> {
            auto& io = owner.executor_context();
            result->routed = std::make_unique<Session>(io);
            auto& s = *result->routed;
            // Cancellation of the enclosing timeout must reach DNS, detours
            // and any handshake already using the new session.
            auto token = co_await capy::this_coro::stop_token;
            std::stop_callback cancel(token, [&s]() noexcept { s.close(); });
            if (s.closed) co_return capy::results<>{std::make_error_code(std::errc::operation_canceled)};
            owner.attach_session(s, std::move(*result->quota));
            result->quota.reset();
            s.ensure_mutable_extras().originating_plugin = &origin;
            s.handshake_deadline = deadline;
            s.begin_traffic(TrafficProtocol::plugin, request->port);
            auto const& policy = kind == Kind::carrier ? *origin.carrier :
                s.route_snapshot ? s.route_snapshot->matcher : owner.routing_policy();
            bool ok = kind != Kind::carrier && s.ordered_tcp ? co_await route_ordered_stream_tcp(s, io, *request, nullptr, no_payload)
                                    : !(co_await dial_destination(s, io, policy, *request, deadline));
            if (!ok || s.closed) co_return capy::results<>{std::make_error_code(std::errc::connection_refused)};
#ifdef NEXUS_PLUGIN_TLS
            if (kind == Kind::carrier && origin.secure) {
                result->secure = std::make_unique<SecureStream>();
                if (auto ec = co_await result->secure->start(s, *origin.secure, deadline))
                    co_return capy::results<>{ec};
            }
#endif
            s.relaying = true;
            s.touched = Clock::now();
            co_return capy::results<>{};
        }

        using Buffers = std::span<capy::mutable_buffer>;

        // Advance only our descriptor copies. The plugin owns the original
        // offsets and receives the completed prefix once, including on EOF.
        static auto advance(Buffers& buffers, std::size_t n) noexcept -> void {
            while (n && !buffers.empty()) {
                auto& b = buffers.front();
                if (n < b.size()) {
                    b = {static_cast<std::uint8_t*>(b.data()) + n, b.size() - n};
                    break;
                }
                n -= b.size();
                buffers = buffers.subspan(1);
            }
        }

        auto tunnel_io(Session& s, Buffers& buffers, udp::Deadline deadline) -> capy::task<capy::results<>> {
            auto stop = co_await capy::this_coro::stop_token;
            do {
                auto part = buffers.front();
                auto* data = static_cast<std::uint8_t*>(part.data());
                std::size_t n = 0;
                bool ok = false;
#ifdef NEXUS_PLUGIN_TLS
                if (channel->secure) {
                    auto& stream = *channel->secure->stream;
                    if (kind == Kind::finish) ok = co_await stream.close_output();
                    else if (kind == Kind::write) {
                        ok = co_await stream.send({data, part.size()});
                        if (ok) n = part.size();
                    } else {
                        auto read = co_await stream.read({data, part.size()});
                        if (read && *read <= part.size()) { n = *read; ok = true; }
                    }
                } else
#endif
                if (kind == Kind::finish) ok = co_await s.tunnel->close_output();
                else if (kind == Kind::write) {
                    if (s.tunnel) {
                        ok = co_await s.tunnel->send({data, part.size()});
                        if (ok) n = part.size();
                    } else {
                        // Shaping observes the entire first write, even if a
                        // record header is split across multiple leases.
                        std::vector<std::uint8_t> joined;
                        std::span<std::uint8_t const> input{data, part.size()};
                        if (exact && buffers.size() > 1) {
                            std::size_t size = 0;
                            for (auto b : buffers) size += b.size();
                            joined.reserve(size);
                            for (auto b : buffers) {
                                auto start = static_cast<std::uint8_t const*>(b.data());
                                joined.insert(joined.end(), start, start + b.size());
                            }
                            input = joined;
                        }
                        ok = co_await replay_shaped_direct(s, input, {}, deadline);
                        if (ok) n = input.size();
                    }
                } else {
                    auto read = co_await s.tunnel->read({data, part.size()});
                    if (read && *read <= part.size()) { n = *read; ok = true; }
                }
                if (!ok) co_return capy::results<>{std::make_error_code(std::errc::io_error)};
                bytes += n;
                if (!n || !exact) break;
                advance(buffers, n);
                if (buffers.empty()) break;
                if (s.closed || stop.stop_requested())
                    co_return capy::results<>{std::make_error_code(std::errc::operation_canceled)};
                if (Clock::now() >= deadline)
                    co_return capy::results<>{std::make_error_code(std::errc::timed_out)};
            } while (true);
            co_return capy::results<>{};
        }

        auto run(udp::Deadline deadline, Server& owner, Profile const& origin) -> capy::task<int> {
            if (std::chrono::steady_clock::now() >= deadline) co_return task_timeout;
            auto failure = [](std::error_code ec) { return (capy::is_timeout(ec) || ec == std::errc::timed_out) ? task_timeout : task_failed; };
            if (kind == Kind::route || kind == Kind::carrier) {
                auto [ec] = co_await corosio::timeout(connect_route(owner, origin, deadline), deadline);
                if (Clock::now() >= deadline) co_return task_timeout;
                co_return ec ? failure(ec) : task_ok;
            }
            if (kind == Kind::accept) {
                auto [ec, socket] = co_await corosio::timeout(channel->listener()->accept(), deadline);
                if (ec) co_return failure(ec);
                result->io.emplace<corosio::tcp_socket>(std::move(socket));
            } else if (kind == Kind::dial) {
                auto& socket = result->io.emplace<corosio::tcp_socket>(owner.executor_context());
                bool preparation_failed = false;
                auto [ec, selected] = co_await physical_dial(socket, {&*peer, 1}, owner.direct_socket_options(),
                                                             preparation_failed, deadline);
                auto status = dial_result(ec, preparation_failed, deadline, false);
                if (status != TunnelConnectResult::connected)
                    co_return status == TunnelConnectResult::timeout ? task_timeout : task_failed;
            } else {
                auto& socket = *channel->socket();
                auto buffers = batch.empty() ? std::span(&first, 1) : std::span(batch);
                auto* s = channel->routed.get();
                if (s && s->closed) co_return task_failed;
                if (s && (channel->encrypted() || s->tunnel || (kind == Kind::write && s->direct_shaping_pending()))) {
                    shaped = !s->tunnel && !channel->encrypted();
                    auto [ec] = co_await corosio::timeout(tunnel_io(*s, buffers, deadline), deadline);
                    if (ec) { s->close(); co_return failure(ec); }
                    if (kind == Kind::read && (exact ? !buffers.empty() : !bytes)) co_return task_eof;
                } else if (kind == Kind::finish) {
                    if (auto ec = socket.shutdown(corosio::shutdown_send)) co_return failure(ec);
                } else {
                    for (;;) {
                        std::error_code ec;
                        std::size_t n;
                        if (kind == Kind::write) {
                            auto [err, count] = co_await corosio::timeout(socket.write_some(buffers), deadline);
                            ec = err; n = count;
                        } else {
                            auto [err, count] = co_await corosio::timeout(socket.read_some(buffers), deadline);
                            ec = err; n = count;
                        }
                        bytes += n;
                        if (kind == Kind::read && (capy::is_eof(ec) || (!ec && !n))) co_return task_eof;
                        if (ec) co_return failure(ec);
                        if (!n) co_return task_failed;
                        if (!exact) break;
                        advance(buffers, n);
                        if (buffers.empty()) break;
                        if (Clock::now() >= deadline) co_return task_timeout;
                        if ((co_await capy::this_coro::stop_token).stop_requested()) co_return task_cancelled;
                    }
                }
            }
            co_return task_ok;
        }
    };
}
