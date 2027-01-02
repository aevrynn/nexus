module relay;
import std;
import config.listen_types;
import sniff.route_tcp;
import containers.flat_hash_map;
import containers.ring_queue;
import containers.swiss_group;
import proxy.v5;
import rules;
import http.connect;
import net.datagram_frame;
import net.ordered_datagram;
import net.udp_connect;
import net.udp_socket;
import platform.ip_address;
import platform.socket_fast_io;
import platform.udp_batch;
import sniff.udp_quic;
import sniff.route_udp;
import dns.message;
import capy;
import corosio;
import relay.listener_options;
import :platform;

namespace relay {
    namespace {
        struct EndpointKey {
            std::array<std::uint8_t, 16> addr{};
            std::uint16_t port = 0; std::uint8_t family = 0;
            auto operator==(EndpointKey const&) const noexcept -> bool = default;
        };
        struct EndpointKeyHash {
            using is_avalanching = void;
            auto operator()(EndpointKey const& k) const noexcept -> std::size_t {
                std::uint64_t a = 0, b = 0;
                std::memcpy(&a, k.addr.data(), 8);
                if (k.family == 6) std::memcpy(&b, k.addr.data() + 8, 8);
                auto const meta = (static_cast<std::uint64_t>(k.family) << 16) | k.port;
                return static_cast<std::size_t>(containers::mul_mix64(a ^ containers::fast_hash_u64(meta), b ^ 0x9e3779b97f4a7c15ull));
            }
        };
        auto make_endpoint_key(io::endpoint const& ep) noexcept -> EndpointKey {
            EndpointKey k{}; k.port = ep.port();
            if (ep.address().is_v6()) { k.family = 6; auto b = ep.address().to_v6().to_bytes(); std::memcpy(k.addr.data(), b.data(), 16); }
            else { k.family = 4; auto b = ep.address().to_v4().to_bytes(); std::memcpy(k.addr.data(), b.data(), 4); }
            return k;
        }
        template<class KeepGoing, class OnPacket>
        auto drain_udp_recv_batch(std::uintptr_t handle, int max_rounds, KeepGoing&& keep_going, OnPacket&& on_packet) -> void {
            if (handle == platform::kInvalidSocketHandle || !platform::has_nonblock_udp_sendto()) return;
            struct Ctx { KeepGoing& kg; OnPacket& op; } ctx{keep_going, on_packet};
            udp_batch_platform::drain_udp_recv_batch(
                handle, max_rounds,
                [](void* p) noexcept -> bool { return static_cast<Ctx*>(p)->kg(); },
                [](void* p, io::endpoint const& ep, std::span<std::uint8_t const> d) { static_cast<Ctx*>(p)->op(ep, d); },
                &ctx);
        }
        struct PacketBufPool {
            std::vector<std::vector<std::uint8_t>> free_;
            auto acquire(std::span<std::uint8_t const> bytes) -> std::vector<std::uint8_t> {
                std::vector<std::uint8_t> out;
                if (!free_.empty()) { out = std::move(free_.back()); free_.pop_back(); }
                out.assign(bytes.begin(), bytes.end());
                return out;
            }
            auto release(std::vector<std::uint8_t>&& buf) noexcept -> void {
                if (free_.size() < 64 && buf.capacity() > 0 && buf.capacity() <= 8192) {
                    buf.clear(); try { free_.push_back(std::move(buf)); } catch (...) {}
                }
            }
        };

        auto endpoint_to_udp(io::endpoint const& ep) noexcept -> net::UdpEndpoint {
            net::UdpEndpoint u{}; u.port = ep.port();
            if (ep.address().is_v6()) { u.family = 6; std::ranges::copy(ep.address().to_v6().to_bytes(), u.address.begin()); }
            else { u.family = 4; std::ranges::copy(ep.address().to_v4().to_bytes(), u.address.begin()); }
            return u;
        }

        auto detect_udp_protocol(std::span<std::uint8_t const> payload) noexcept -> std::optional<rules::Protocol> {
            if (dns::parse_query(payload).has_value()) return rules::Protocol::dns;
            if (auto protocol = sniff::UdpSniffer{}.inspect(payload)) return protocol;
            if (sniff::sniff_quic_datagram(payload).status == sniff::QuicProbeStatus::matched) return rules::Protocol::quic;
            return std::nullopt;
        }
    }

    class FixedUdpInbound {
        struct Flow {
            Session session;
            io::endpoint client;
            std::optional<io::udp_socket> upstream;
            io::endpoint resolved_target;
            pro::proxy<TunnelFacade> tunnel;
            bool active = true, trim_pending = false;
            containers::BoundedRing<std::vector<std::uint8_t>, 64> tx_queue;
            capy::async_event work;
            explicit Flow(io::io_context& ctx, io::endpoint c) : session(ctx), client(c) {}
            auto cancel() noexcept -> void {
                if (!std::exchange(active, false)) return;
                work.set();
                if (upstream) upstream->close();
                if (tunnel) tunnel->cancel();
                if (!session.closed) session.close();
            }
        };
        struct DownPacket { io::endpoint to; std::vector<std::uint8_t> data; };
        static constexpr std::size_t kMaxDownQueue = 512;
        Server& server_; io::udp_socket socket_; std::string target_host_;
        std::uint16_t target_port_; net::ProxyAddress target_addr_{};
        std::optional<std::uint32_t> idle_timeout_ms_;
        Clock::time_point next_trim_ = Clock::time_point::max();
        containers::FlatHashMap<EndpointKey, std::shared_ptr<Flow>, EndpointKeyHash> flows_;
        containers::BoundedRing<DownPacket, kMaxDownQueue> tx_down_; PacketBufPool buf_pool_; capy::async_event tx_down_ev_;
        bool stopping_ = false, draining_ = false, down_writer_active_ = false;
        std::size_t active_tasks_ = 0; bool* server_active_flag_ = nullptr;

        auto sync_active_flag() noexcept -> void {
            if (server_active_flag_) *server_active_flag_ = (active_tasks_ > 0 || down_writer_active_ || !flows_.empty() || !tx_down_.empty());
        }
        auto enqueue_reply(io::endpoint const& client, std::span<std::uint8_t const> bytes) noexcept -> void {
            if (stopping_ || tx_down_.full()) return;
            try { tx_down_.push_back({client, buf_pool_.acquire(bytes)}); tx_down_ev_.set(); } catch (...) {}
        }
        auto down_writer_loop() -> capy::task<> {
            struct Done { FixedUdpInbound& self; ~Done() { self.down_writer_active_ = false; if (self.draining_ && self.flows_.empty()) self.socket_.close(); self.sync_active_flag(); } } done{*this};
            while (!stopping_) {
                if (tx_down_.empty()) {
                    if (draining_ && flows_.empty()) break;
                    tx_down_ev_.clear();
                    if (!tx_down_.empty()) continue;
                    if (auto [ec] = co_await tx_down_ev_.wait(); ec) break;
                    continue;
                }
                if (auto const handle = platform::to_socket_handle(socket_.native_handle());
                    handle != platform::kInvalidSocketHandle && platform::has_nonblock_udp_sendto()) {
                    auto const n = std::min(tx_down_.size(), platform::kUdpBatchMax);
                    std::array<udp_batch_platform::UdpBatchOutItem, platform::kUdpBatchMax> items{};
                    for (std::size_t i = 0; i < n; ++i)
                        items[i] = {tx_down_[i].to, tx_down_[i].data.data(), tx_down_[i].data.size()};
                    if (auto sent = udp_batch_platform::try_send_udp_batch_multi(handle, std::span(items).first(n)); sent && *sent > 0) {
                        for (std::size_t i = 0; i < *sent; ++i) { buf_pool_.release(std::move(tx_down_.front().data)); tx_down_.pop_front(); }
                        continue;
                    }
                }
                auto pkt = std::move(tx_down_.front()); tx_down_.pop_front();
                (void)co_await socket_.send_to(capy::const_buffer(pkt.data.data(), pkt.data.size()), pkt.to);
                buf_pool_.release(std::move(pkt.data));
            }
        }
        auto decide_route(Flow& flow, std::span<std::uint8_t const> payload) -> std::optional<std::size_t> {
            auto const& policy = flow.session.route_snapshot ? flow.session.route_snapshot->matcher : server_.routing_policy();
            auto pick = [&](std::size_t out) -> std::optional<std::size_t> { auto c = policy.choose_outbound(out, target_host_, true); return c == 1 ? std::nullopt : std::optional(c); };
            if (auto ov = flow.session.mode_override_outbound(target_host_, true)) return pick(*ov);
            if (flow.session.ordered_tcp && flow.session.ordered_tcp->udp) {
                auto const& ord = *flow.session.ordered_tcp;
                net::stream_datagrams::RouteIdleTimeout idle;
                std::optional<rules::Protocol> proto;
                bool inspected = false;
                auto inspect = [&]() -> bool {
                    if (!inspected) { proto = detect_udp_protocol(payload); inspected = true; }
                    return proto.has_value();
                };
                auto finish = [&](std::size_t outbound) {
                    if (idle.adaptive && !idle.milliseconds) inspect();
                    if (auto ms = idle.resolve(proto, target_port_)) flow.session.relay_idle_timeout_ms = ms;
                    return pick(outbound);
                };
                rules::ProgramInput input{.port = target_port_, .network = rules::Network::udp, .source_port = flow.client.port(), .route_mode = flow.session.active_route_mode()};
                if (target_addr_.family == net::ProxyAddressFamily::domain) input.explicit_domain = target_host_; else input.ip = target_host_;
                if (flow.session.inbound) input.inbound = *flow.session.inbound;
                auto src_str = flow.client.address().to_string(); input.source_ip = src_str;
                rules::ProgramCursor cursor;
                for (;;) {
                    auto next = cursor.poll(ord.program, input);
                    if (!next) return std::nullopt;
                    if (next->kind == rules::ProgramPreflightKind::uncertain) {
                        if (ord.unknown_policy != sniff::UnknownRoutePolicy::skip || !cursor.skip_unknown(next->rule_index)) return std::nullopt;
                        continue;
                    }
                    if (next->kind == rules::ProgramPreflightKind::exhausted) return finish(ord.fallback);
                    auto step = *next->step;
                    if (step.action.kind == rules::ProgramActionKind::sniff && inspect() &&
                        sniff::UdpSniffer{step.action.sniff_protocols}.allows(*proto))
                        sniff::apply_udp_protocol(input, *proto);
                    idle.apply(step.action);
                    if (step.action.kind == rules::ProgramActionKind::reject) return std::nullopt;
                    if (step.action.kind == rules::ProgramActionKind::route || step.action.kind == rules::ProgramActionKind::bypass) return finish(step.action.outbound);
                    if (!cursor.complete(step)) return std::nullopt;
                }
            }
            rules::MatchInput m{.port = target_port_, .network = rules::Network::udp};
            if (target_addr_.family == net::ProxyAddressFamily::domain) m.domain = target_host_; else m.ip = target_host_;
            if (flow.session.inbound) m.inbound = *flow.session.inbound;
            auto matched = policy.match(m);
            return (!matched || *matched == 1) ? std::nullopt : std::optional(*matched);
        }

        auto run_flow(std::shared_ptr<Flow> flow, std::size_t outbound, EndpointKey key) -> capy::task<> {
            struct Guard {
                FixedUdpInbound& self; std::shared_ptr<Flow> f; EndpointKey key;
                ~Guard() {
                    f->cancel();
                    if (auto it = self.flows_.find(key); it != self.flows_.end() && it->second == f) self.flows_.erase(it);
                    self.tx_down_ev_.set();
                }
            } guard{*this, flow, key};
            std::stop_callback stop_flow(flow->session.stop.get_token(), [f = flow.get()]() noexcept { f->cancel(); });
            if (!flow->active) co_return;
            auto& ctx = server_.executor_context();
            auto deadline = Clock::now() + std::chrono::milliseconds(flow->session.direct_connect_timeout_ms);
            if (outbound == 0) {
                io::endpoint dst;
                if (target_addr_.family == net::ProxyAddressFamily::domain) {
                    auto src = endpoint_to_udp(flow->client);
                    auto eps = co_await resolve_udp_domain(flow->session, ctx, target_host_, target_port_, deadline, &src);
                    if (!eps || eps->empty() || stopping_ || !flow->active) co_return;
                    dst = eps->front();
                } else if (target_addr_.family == net::ProxyAddressFamily::ipv6) {
                    std::array<unsigned char, 16> b{}; std::copy_n(target_addr_.bytes.begin(), 16, b.begin());
                    dst = {io::ipv6_address(b), target_port_};
                } else {
                    std::array<unsigned char, 4> b{}; std::copy_n(target_addr_.bytes.begin(), 4, b.begin());
                    dst = {io::ipv4_address(b), target_port_};
                }
                flow->resolved_target = dst; flow->upstream.emplace(ctx);
                auto* binding = flow->session.direct_tcp_options ? &flow->session.direct_tcp_options->binding : nullptr;
                auto setup = binding && !binding->protect_path.empty()
                    ? co_await net::prepare_protected_udp(*flow->upstream, dst, *binding, deadline, flow->client.port())
                    : net::prepare_udp_socket(*flow->upstream, dst, binding, deadline, flow->client.port());
                if (setup || !flow->active || stopping_ || flow->session.closed) co_return;
                flow->session.select_traffic_path(ConnectPath::direct);
                auto writer = [&]() -> capy::task<capy::results<>> {
                    while (!stopping_ && flow->active) {
                        if (flow->tx_queue.empty()) { flow->work.clear(); if (auto [ec] = co_await flow->work.wait(); ec) break; continue; }
                        if (auto const handle = platform::to_socket_handle(flow->upstream->native_handle());
                            handle != platform::kInvalidSocketHandle && platform::has_nonblock_udp_sendto()) {
                            auto const n = std::min(flow->tx_queue.size(), platform::kUdpBatchMax);
                            std::array<udp_batch_platform::UdpBatchSlice, platform::kUdpBatchMax> items{};
                            for (std::size_t i = 0; i < n; ++i)
                                items[i] = {flow->tx_queue[i].data(), flow->tx_queue[i].size()};
                            auto sent = udp_batch_platform::try_send_udp_batch_single(handle, flow->resolved_target, std::span(items).first(n));
                            if (sent && *sent > 0) {
                                std::size_t total = 0;
                                for (std::size_t i = 0; i < *sent; ++i) {
                                    total += flow->tx_queue.front().size(); buf_pool_.release(std::move(flow->tx_queue.front())); flow->tx_queue.pop_front();
                                }
                                flow->session.touched = Clock::now(); if (total) flow->session.count_traffic(true, total, false); continue;
                            }
                            if (!sent) {
                                if (sent.error() != std::errc::message_size) break;
                                buf_pool_.release(std::move(flow->tx_queue.front())); flow->tx_queue.pop_front(); continue;
                            }
                        }
                        auto pkt = std::move(flow->tx_queue.front()); flow->tx_queue.pop_front();
                        auto [ec, n] = co_await flow->upstream->send_to(capy::const_buffer(pkt.data(), pkt.size()), flow->resolved_target);
                        buf_pool_.release(std::move(pkt));
                        if (ec) { if (ec == std::errc::message_size) continue; break; }
                        flow->session.touched = Clock::now(); if (n) flow->session.count_traffic(true, n, false);
                    }
                    flow->cancel(); co_return capy::results<>{};
                };
                auto reader = [&]() -> capy::task<capy::results<>> {
                    std::array<std::uint8_t, 65536> buf;
                    while (!stopping_ && flow->active) {
                        io::endpoint peer;
                        auto [ec, n] = co_await flow->upstream->recv_from(capy::mutable_buffer(buf.data(), buf.size()), peer);
                        if (ec || stopping_ || !flow->active) break;
                        auto now = Clock::now(); std::size_t batch_bytes = 0; bool saw_reply = false;
                        auto on_reply = [&](io::endpoint const& p, std::span<std::uint8_t const> d) {
                            if (p == flow->resolved_target) { saw_reply = true; batch_bytes += d.size(); enqueue_reply(flow->client, d); }
                        };
                        on_reply(peer, std::span(buf.data(), n));
                        drain_udp_recv_batch(platform::to_socket_handle(flow->upstream->native_handle()), 1, [&] { return !stopping_ && flow->active; }, on_reply);
                        if (saw_reply) { flow->session.touched = now; if (batch_bytes) flow->session.count_traffic(false, batch_bytes, false); }
                    }
                    flow->cancel();
                    co_return capy::results<>{};
                };
                (void)co_await capy::when_all(writer(), reader());
                co_return;
            }
            if (!flow->session.tunnel_factories || outbound < 2 || outbound - 2 >= flow->session.tunnel_factories->size()) co_return;
            auto const& factory = (*flow->session.tunnel_factories)[outbound - 2];
            flow->tunnel = factory(flow->session, ctx, false);
            if (!flow->tunnel) co_return;
            auto pt = flow->tunnel->packet_transport();
            if (pt.kind != net::PacketTransportKind::framed && !pt.native) co_return;
            if (co_await flow->tunnel->connect_packets(target_addr_, deadline) != TunnelConnectResult::connected) co_return;
            if (pt.preface) {
                net::PacketPreface preface;
                auto req = preface.write(*pt.preface, target_addr_, false);
                if (req.empty() || !co_await flow->tunnel->send(req)) co_return;
            }
            flow->session.select_traffic_path(ConnectPath::tunnel);
            auto writer = [&]() -> capy::task<capy::results<>> {
                std::vector<std::uint8_t> wire;
                while (!stopping_ && flow->active) {
                    if (flow->tx_queue.empty()) { flow->work.clear(); if (auto [ec] = co_await flow->work.wait(); ec) break; continue; }
                    auto pkt = std::move(flow->tx_queue.front()); flow->tx_queue.pop_front();
                    auto const pkt_len = pkt.size();
                    bool sent;
                    if (pt.native) {
                        sent = co_await pt.native.send(target_addr_, pkt);
                        buf_pool_.release(std::move(pkt));
                    } else {
                        auto ok = net::encode_datagram_into(wire, pt.framing, target_addr_, pkt);
                        buf_pool_.release(std::move(pkt));
                        sent = ok && co_await flow->tunnel->send(wire);
                    }
                    if (!sent) break;
                    flow->session.touched = Clock::now(); flow->session.count_traffic(true, pkt_len, true, outbound);
                }
                flow->cancel();
                co_return capy::results<>{};
            };
            auto deliver = [&](std::span<std::uint8_t const> payload) {
                flow->session.touched = Clock::now();
                flow->session.count_traffic(false, payload.size(), true, outbound);
                enqueue_reply(flow->client, payload);
            };
            auto native_reader = [&]() -> capy::task<capy::results<>> {
                while (!stopping_ && flow->active) {
                    auto packet = co_await pt.native.receive();
                    if (!packet || stopping_ || !flow->active) break;
                    if (packet->destination.matches(target_addr_)) deliver(packet->payload);
                }
                flow->cancel();
                co_return capy::results<>{};
            };
            auto reader = [&]() -> capy::task<capy::results<>> {
                std::array<std::uint8_t, 65536> buf;
                net::DatagramDecoder dec(pt.framing, target_addr_);
                while (!stopping_ && flow->active) {
                    auto n = co_await flow->tunnel->read(buf);
                    if (!n || !*n || stopping_ || !flow->active) break;
                    auto span = std::span(buf).first(*n);
                    while (!span.empty()) {
                        auto step = dec.next(span);
                        span = span.subspan(step.consumed);
                        if (step.status == net::DatagramStatus::accepted) {
                            deliver(step.payload);
                        } else if (step.status != net::DatagramStatus::incomplete) {
                            flow->cancel();
                            co_return capy::results<>{};
                        }
                    }
                }
                flow->cancel();
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(writer(), pt.native ? native_reader() : reader());
        }

        auto handle_incoming(io::endpoint const& client, std::span<std::uint8_t const> payload, Clock::time_point now) -> void {
            if (!client.port()) return;
            auto const key = make_endpoint_key(client);
            std::shared_ptr<Flow> flow;
            if (auto it = flows_.find(key); it != flows_.end() && !it->second->session.closed) flow = it->second;
            if (!flow) {
                if (server_.shedding_memory()) return;
                auto lease = server_.acquire_session();
                if (!lease) return;
                flow = std::make_shared<Flow>(server_.executor_context(), client);
                server_.attach_session(flow->session, std::move(*lease));
                flow->session.relay_idle_timeout_ms = *idle_timeout_ms_;
                flow->session.datagram_source = endpoint_to_udp(client);
                flow->session.relaying = true;
                flow->session.begin_traffic(TrafficProtocol::fixed_udp, target_port_);
                flow->session.select_traffic_path(ConnectPath::datagrams);
                auto outbound = decide_route(*flow, payload);
                if (!outbound) { flow->session.close(); return; }
                flows_.insert_or_assign(key, flow);
                ++active_tasks_; sync_active_flag();
                auto finish = [self = this]() noexcept { --self->active_tasks_; self->sync_active_flag(); };
                try {
                    capy::run_async(server_.executor_context().get_executor(), finish,
                        [finish](std::exception_ptr) noexcept { finish(); })(run_flow(flow, *outbound, key));
                } catch (...) { flows_.erase(key); finish(); flow->session.close(); return; }
            }
            if (!flow->tx_queue.full()) {
                flow->tx_queue.push_back(buf_pool_.acquire(payload));
                flow->session.touched = now;
                if (flow->tx_queue.size() > 1 && !flow->trim_pending) {
                    flow->trim_pending = true;
                    next_trim_ = std::min(next_trim_, now + std::chrono::seconds(1));
                }
                flow->work.set();
            }
        }

        auto recv_loop() -> capy::task<> {
            std::array<std::uint8_t, 65536> buf;
            while (!stopping_ && !draining_) {
                io::endpoint client;
                auto [ec, n] = co_await socket_.recv_from(capy::mutable_buffer(buf.data(), buf.size()), client);
                if (ec || stopping_ || draining_) break;
                auto now = Clock::now();
                handle_incoming(client, std::span(buf).first(n), now);
                drain_udp_recv_batch(platform::to_socket_handle(socket_.native_handle()), 2, [&] { return !stopping_ && !draining_; },
                    [&](io::endpoint const& ep, std::span<std::uint8_t const> d) { handle_incoming(ep, d, now); });
            }
        }

    public:
        FixedUdpInbound(Server& server, std::string host, std::uint16_t port, net::ProxyAddress addr, std::optional<std::uint32_t> idle_ms)
            : server_(server), socket_(server.executor_context()), target_host_(std::move(host)),
              target_port_(port), target_addr_(addr), idle_timeout_ms_(idle_ms) { flows_.reserve(64); }

        auto start(io::endpoint ep, bool& active_flag, config::ListenOptions const& listen_opts) -> std::expected<std::uint16_t, std::error_code> {
            server_active_flag_ = &active_flag;
            if (!idle_timeout_ms_) idle_timeout_ms_ = effective_udp_timeout_ms(listen_opts, 60000);
            if (auto ec = open_and_bind_udp_listener(socket_, ep, listen_opts)) { socket_.close(); return std::unexpected(ec); }
            auto bound = socket_.local_endpoint().port();
            struct WriterGuard { FixedUdpInbound& s; bool armed = true; ~WriterGuard() { if (armed) { s.down_writer_active_ = false; s.socket_.close(); s.sync_active_flag(); } } };
            auto finish = [self = this]() noexcept { --self->active_tasks_; self->sync_active_flag(); };
            auto on_err = [finish](std::exception_ptr) noexcept { finish(); };
            auto spawn = [&](auto&& make_task) -> bool {
                ++active_tasks_; sync_active_flag();
                try { capy::run_async(server_.executor_context().get_executor(), finish, on_err)(make_task()); return true; }
                catch (...) { finish(); return false; }
            };
            { WriterGuard wg{*this}; down_writer_active_ = true; if (!spawn([&] { return down_writer_loop(); })) return std::unexpected(std::make_error_code(std::errc::not_enough_memory)); wg.armed = false; }
            try { if (!spawn([&] { return recv_loop(); })) { stop(); return std::unexpected(std::make_error_code(std::errc::not_enough_memory)); } } catch (...) { stop(); throw; }
            return bound;
        }
        [[nodiscard]] auto target_addr() const noexcept -> net::ProxyAddress const& { return target_addr_; }
        auto poll(Clock::time_point now) -> void {
            // A single packet uses the inline slot. Reclaim burst pages only
            // after a quiet second. Session expiry is handled by finish_poll.
            if (now < next_trim_) return;
            next_trim_ = Clock::time_point::max();
            for (auto& [k, f] : flows_) {
                if (!f->trim_pending || !f->active) continue;
                if (f->tx_queue.empty() && now - f->session.touched >= std::chrono::seconds(1)) {
                    f->tx_queue.clear();
                    f->trim_pending = false;
                } else next_trim_ = now + std::chrono::seconds(1);
            }
        }
        auto drain() noexcept -> void { draining_ = true; tx_down_ev_.set(); if (!down_writer_active_ || (flows_.empty() && tx_down_.empty())) socket_.close(); }
        auto stop() noexcept -> void { stopping_ = true; draining_ = true; tx_down_.clear(); tx_down_ev_.set(); socket_.close(); for (auto& [k, f] : flows_) f->cancel(); sync_active_flag(); }
    };

    auto Server::set_fixed_udp_target(std::string_view host, std::uint16_t port, std::optional<std::uint32_t> idle_ms) -> bool {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty() ||
            host.empty() || host.size() > 253 || !port || (idle_ms && (*idle_ms < 1000 || *idle_ms > 3600000))) return false;
        auto auth = host.contains(':') ? "[" + std::string(host) + "]:" + std::to_string(port) : std::string(host) + ":" + std::to_string(port);
        auto parsed = http::parse_destination_authority(auth);
        if (parsed.status != http::ConnectStatus::accepted) return false;
        net::ProxyAddress addr{.port = port};
        if (parsed.kind == http::HostKind::domain) {
            addr.family = net::ProxyAddressFamily::domain; addr.length = static_cast<std::uint8_t>(parsed.host.size());
            std::ranges::copy(parsed.host, addr.bytes.begin());
        } else {
            addr.family = parsed.kind == http::HostKind::ipv4 ? net::ProxyAddressFamily::ipv4 : net::ProxyAddressFamily::ipv6;
            addr.length = parsed.kind == http::HostKind::ipv4 ? 4 : 16;
            std::ranges::copy_n(parsed.address.begin(), addr.length, addr.bytes.begin());
        }
        fixed_udp_inbound = std::make_shared<FixedUdpInbound>(*this, std::string(host), port, addr, idle_ms);
        return true;
    }

    auto Server::start_fixed_udp(io::endpoint ep) -> std::expected<std::uint16_t, std::error_code> {
        if (!fixed_udp_inbound) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        if (auto active = activate_context(); !active) { stop(); return std::unexpected(active.error()); }
        try {
            auto bound = fixed_udp_inbound->start(ep, accept_task_active, listen_options);
            if (!bound) { stop(); return std::unexpected(bound.error()); }
            auto const& pa = fixed_udp_inbound->target_addr();
            if (pa.port == *bound && pa.family != net::ProxyAddressFamily::domain) {
                bool const v4 = pa.family == net::ProxyAddressFamily::ipv4;
                bool const same_ip = v4
                    ? (!ep.is_v6() && (ep.address().is_unspecified()
                        ? (pa.bytes[0] == 127)
                        : std::ranges::equal(std::span(pa.bytes).first(4), ep.address().to_v4().to_bytes())))
                    : (ep.is_v6() && (ep.address().is_unspecified()
                        ? (std::ranges::all_of(std::span(pa.bytes).first(15), [](auto b) { return b == 0; }) && pa.bytes[15] == 1)
                        : std::ranges::equal(std::span(pa.bytes).first(16), ep.address().to_v6().to_bytes())));
                if (same_ip) { stop(); return std::unexpected(std::make_error_code(std::errc::invalid_argument)); }
            }
            bound_listener = io::endpoint(ep.address(), *bound); inbound_type = Inbound::fixed_udp;
            running = true; accepting = true; return *bound;
        } catch (...) { stop(); throw; }
    }

    auto Server::poll_fixed_udp(Clock::time_point now) -> void { if (fixed_udp_inbound) fixed_udp_inbound->poll(now); }
    auto Server::drain_fixed_udp() noexcept -> void { if (fixed_udp_inbound) fixed_udp_inbound->drain(); }
    auto Server::stop_fixed_udp() noexcept -> void { if (fixed_udp_inbound) fixed_udp_inbound->stop(); }
}
