// UDP FakeIP adapter helpers for the TUN host.
export module cli.tun_fakeip;
import std;
import capy;
import corosio;
import cli.tun_owner_lookup;
#ifdef NEXUS_ENABLE_FAKEIP
import dns.fakeip_request;
#endif
import dns.message;
import net.datagram_frame;
import net.ordered_datagram;
import net.stream_relay;
import net.udp_dial;
import platform.ip_address;
import relay;
import rules;
import sniff.udp_quic;
import socks5;
import udp;
import udp.route;
import uot;

export namespace cli::tun_enabled {
    struct TunFakeIpOps {
#ifdef NEXUS_ENABLE_FAKEIP
        using Clock = std::chrono::steady_clock;

        template<class UdpAliases>
        static auto retire_udp_alias(UdpAliases& aliases, udp::FlowId id) noexcept -> void {
            auto found = aliases.find(id);
            if (found == aliases.end()) return;
            found->second->proxy_failed = true;
            found->second->tx_work.set();
            if (found->second->tunnel) found->second->tunnel->cancel();
            found->second->socket.close();
            found->second->session.close();
            found->second->pending_event.set();
            aliases.erase(found);
        }

        template<class Bridge, class AliasFlow>
        static auto drop_pending_packets(Bridge& bridge, udp::FlowId id, AliasFlow& flow) noexcept -> void {
            while (!flow.pending_packets.empty()) {
                auto tok = flow.pending_packets.front().token;
                flow.pending_packets.pop_front();
                if (tok) (void)bridge.complete(id, tok, false, now_ms());
            }
            flow.pending_bytes = 0;
        }

        template<class AliasFlow>
        static auto enqueue_pending_packet(AliasFlow& flow, std::uint64_t token, std::span<std::uint8_t const> payload) -> bool {
            if (flow.pending_full() || flow.pending_bytes_full(payload.size())) {
                flow.pending_event.set();
                return false;
            }
            std::vector<std::uint8_t> copy(payload.begin(), payload.end());
            flow.pending_packets.emplace_back(typename AliasFlow::PendingPacket{token, std::move(copy)});
            flow.pending_bytes += payload.size();
            flow.pending_event.set();
            return true;
        }

        template<class Impl>
        static auto try_enqueue_pending_udp_alias(Impl&, typename Impl::UdpAliases& aliases,
            net::UdpEndpoint const& alias, net::UdpEndpoint const& source,
            std::span<std::uint8_t const> payload) -> bool {
            for (auto& [id, flow] : aliases) {
                if (!flow || flow->session.closed || flow->ready()) continue;
                if (flow->alias == alias && flow->session.datagram_source && *flow->session.datagram_source == source) {
                    (void)enqueue_pending_packet(*flow, 0, payload);
                    return true;
                }
            }
            return false;
        }

        template<class Impl>
        static auto inspect_alias_quic(Impl& host, typename Impl::UdpAliasFlow& flow, std::string_view domain,
            std::span<std::uint8_t const> payload, Clock::time_point until,
            std::uint32_t max_packets = Impl::UdpAliasFlow::kMaxPendingPackets,
            std::uint32_t max_bytes = sniff::kDefaultSniffMaxCryptoBytes) -> capy::task<sniff::QuicProbeResult> {
            flow.max_pending_packets = max_packets;
            flow.max_pending_bytes = max_bytes ? std::max<std::size_t>(Impl::UdpAliasFlow::kMaxPendingBytes, std::size_t(max_bytes) * 4) : 0;
            auto sanitize = [&](sniff::QuicProbeResult res) -> sniff::QuicProbeResult {
                if (res.status == sniff::QuicProbeStatus::matched && res.domain && res.ech_offered && flow.session.reverse_cache) {
                    auto now_v = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                        Clock::now().time_since_epoch()).count());
                    if (flow.session.reverse_cache->matches_ech_public_name(flow.session.reverse_view, *res.domain,
                            std::optional<std::string_view>(domain), std::nullopt, now_v))
                        res.domain.reset();
                }
                return res;
            };
            auto probe = sniff::make_quic_probe(max_bytes);
            if (!probe) co_return sniff::QuicProbeResult{};
            auto initial = probe->feed(payload);
            if (initial.status == sniff::QuicProbeStatus::matched) {
                if (Clock::now() < until) co_return sanitize(std::move(initial));
                co_return sniff::QuicProbeResult{};
            }
            if (initial.status != sniff::QuicProbeStatus::waiting) co_return sniff::QuicProbeResult{};
            std::size_t index = 0;
            while (!flow.session.closed && !host.stop_flag.load(std::memory_order_acquire) && Clock::now() < until) {
                flow.pending_event.clear();
                if (index < flow.pending_packets.size()) {
                    auto observed = probe->feed(flow.pending_packets[index++].payload);
                    if (observed.status == sniff::QuicProbeStatus::matched) {
                        if (Clock::now() < until) co_return sanitize(std::move(observed));
                        co_return sniff::QuicProbeResult{};
                    }
                    if (observed.status == sniff::QuicProbeStatus::unknown) co_return sniff::QuicProbeResult{};
                    continue;
                }
                if (flow.pending_full() || (flow.max_pending_bytes != 0 && flow.pending_bytes >= flow.max_pending_bytes)) break;
                auto [error] = co_await corosio::timeout(flow.pending_event.wait(), until);
                if (error) break;
            }
            co_return sniff::QuicProbeResult{};
        }

        static auto udp_alias_request(net::UdpEndpoint const& alias) -> socks5::Request {
            socks5::Request request;
            request.status = socks5::Status::accepted;
            request.port = alias.port;
            request.address_type = alias.family == 4 ? 1 : 4;
            request.address_length = alias.family == 4 ? 4 : 16;
            std::copy_n(alias.address.begin(), request.address_length, request.address.begin());
            return request;
        }

        struct UdpAliasTarget {
            std::size_t outbound = 0;
            std::optional<std::size_t> rule;
            bool ordered = false;
            net::UdpEndpoint direct_target{};
            net::ProxyAddress proxy_target{};
        };

        static auto make_domain_proxy_address(std::string_view domain, std::uint16_t port) noexcept -> std::optional<net::ProxyAddress> {
            if (domain.empty() || domain.size() > 255 || !port) return std::nullopt;
            net::ProxyAddress pa{};
            pa.family = net::ProxyAddressFamily::domain;
            pa.port = port;
            pa.length = static_cast<std::uint8_t>(domain.size());
            std::ranges::copy(domain, pa.bytes.begin());
            return pa;
        }

        static auto make_ip_proxy_address(net::UdpEndpoint const& ep) noexcept -> net::ProxyAddress {
            net::ProxyAddress pa{};
            pa.family = ep.family == 6 ? net::ProxyAddressFamily::ipv6 : net::ProxyAddressFamily::ipv4;
            pa.length = ep.family == 6 ? 16 : 4;
            pa.port = ep.port;
            std::copy_n(ep.address.begin(), pa.length, pa.bytes.begin());
            return pa;
        }

        template<class Impl>
        static auto find_udp_alias_target(Impl& host, typename Impl::UdpAliasFlow& flow, net::UdpEndpoint source,
            std::span<std::uint8_t const> payload, Clock::time_point received, Clock::time_point& deadline)
            -> capy::task<std::optional<UdpAliasTarget>> {
            auto& session = flow.session;
            auto const& domain = session.fakeip_target->mapping().domain;
            auto domain_pa = make_domain_proxy_address(domain, flow.alias.port);
            if (!domain_pa) co_return std::nullopt;
            if (session.ordered_tcp) {
                auto route = relay::ordered_datagram_router(session, host.routing.executor_context(), source, true, true);
                net::stream_datagrams::OrderedSniffer inspect = [&host, &flow, domain_sv = std::string_view(domain), payload](
                    Clock::time_point until, std::uint32_t max_pkts, std::uint32_t max_bytes) {
                    return inspect_alias_quic(host, flow, domain_sv, payload, until, max_pkts, max_bytes);
                };
                auto result = co_await route(*domain_pa, payload, received, deadline, inspect);
                if (!result || result->outbound == 1) co_return std::nullopt;
                if (result->outbound >= 2) {
                    net::ProxyAddress pa = *domain_pa;
                    auto const port = result->resolved_port ? result->resolved_port : flow.alias.port;
                    if (result->resolved_domain) {
                        if (auto ov_pa = make_domain_proxy_address(*result->resolved_domain, port)) pa = *ov_pa;
                        else co_return std::nullopt;
                    } else if (!result->candidates.empty()) {
                        pa = make_ip_proxy_address(result->candidates.front());
                    } else {
                        pa.port = port;
                    }
                    net::UdpEndpoint rec = !result->candidates.empty() ? result->candidates.front() : flow.alias;
                    co_return UdpAliasTarget{result->outbound, result->rule, true, rec, pa};
                }
                for (auto const& target : result->candidates)
                    if (!host.routing.protects_fakeip(std::span(target.address).first(target.family == 4 ? 4 : 16)))
                        co_return UdpAliasTarget{0, result->rule, true, target, {}};
                co_return std::nullopt;
            }
            auto const& policy = session.route_snapshot ? session.route_snapshot->matcher : host.routing.routing_policy();
            auto src_span = std::span(source.address).first(source.family == 4 ? 4 : 16);
            auto base_in = session.ingress.apply(rules::MatchInput{.domain = domain, .port = flow.alias.port,
                .network = rules::Network::udp, .source_port = source.port,
                .source_ip_bytes = src_span, .source_interface = host.device_name()});
            if (auto pf = policy.preflight(base_in); pf && *pf) {
                auto chosen = policy.choose_outbound(**pf, domain, true);
                if (chosen == 1) co_return std::nullopt;
                if (chosen >= 2) co_return UdpAliasTarget{chosen, std::nullopt, false, flow.alias, *domain_pa};
            }
            auto result = co_await relay::resolve_udp_domain(session, host.routing.executor_context(),
                domain, flow.alias.port, deadline, &source);
            if (!result || session.closed) co_return std::nullopt;
            for (auto const& candidate : *result) {
                auto address = candidate.address();
                net::UdpEndpoint target{address.is_v4() ? std::uint8_t{4} : std::uint8_t{6}, {}, candidate.port()};
                if (address.is_v4()) { auto b = address.to_v4().to_bytes(); std::ranges::copy(b, target.address.begin()); }
                else {
                    auto ipv6 = address.to_v6();
                    if (ipv6.scope_id()) continue;
                    auto b = ipv6.to_bytes(); std::ranges::copy(b, target.address.begin());
                }
                if (!target.port || address.is_unspecified() ||
                    host.routing.protects_fakeip(std::span(target.address).first(target.family == 4 ? 4 : 16))) continue;
                auto text = address.to_string();
                auto matched = policy.match_with_rule(session.ingress.apply(rules::MatchInput{.domain = domain, .ip = text,
                    .port = target.port, .network = rules::Network::udp, .source_port = source.port,
                    .source_ip_bytes = src_span, .source_interface = host.device_name()}));
                if (!matched) continue;
                auto chosen = policy.choose_outbound(matched->outbound, domain, true);
                if (chosen == 1) continue;
                if (chosen >= 2) co_return UdpAliasTarget{chosen, matched->rule, false, target, *domain_pa};
                co_return UdpAliasTarget{0, matched->rule, false, target, {}};
            }
            co_return std::nullopt;
        }

        template<class Impl>
        static auto alias_proxy_writer(Impl& host, std::shared_ptr<typename Impl::UdpAliasFlow> flow)
            -> capy::task<capy::results<>> {
            while (!host.stop_flag.load(std::memory_order_acquire) && !flow->proxy_failed && !flow->session.closed) {
                if (flow->tx_queue.empty()) {
                    flow->tx_work.clear();
                    auto [ec] = co_await flow->tx_work.wait();
                    if (ec) break;
                    continue;
                }
                auto pkt = std::move(flow->tx_queue.front());
                flow->tx_queue.pop_front();
                if (Clock::now() >= pkt.deadline) continue;
                if (!co_await flow->tunnel->send(pkt.wire)) break;
                flow->session.touched = Clock::now();
                flow->session.count_traffic(true, pkt.payload_size, true);
            }
            flow->proxy_failed = true;
            co_return capy::results<>{};
        }

        template<class Impl>
        static auto alias_proxy_reader(Impl& host, bool is_v6, udp::FlowId id, std::shared_ptr<typename Impl::UdpAliasFlow> flow)
            -> capy::task<capy::results<>> {
            net::stream_relay::PooledRelayBuffer<65536, 4> buf;
            if (!buf.acquire()) { flow->proxy_failed = true; co_return capy::results<>{}; }
            auto rx = std::span<std::uint8_t>(buf.get(), buf.size);
            net::DatagramDecoder decoder(flow->framing, flow->proxy_target);
            while (!host.stop_flag.load(std::memory_order_acquire) && !flow->proxy_failed && !flow->session.closed) {
                auto n = co_await flow->tunnel->read(rx);
                if (!n || *n == 0) break;
                auto span = rx.first(*n);
                while (!span.empty()) {
                    auto feed = decoder.feed(span);
                    span = span.subspan(feed.consumed);
                    if (feed.status == net::DatagramStatus::accepted) {
                        if (auto dg = decoder.packet(); dg && !dg->payload.empty()) {
                            typename Impl::UdpReply rep{is_v6, id, flow->alias.address, flow->alias.port,
                                {dg->payload.begin(), dg->payload.end()}, {}, flow};
                            if (host.udp_replies.size() < 2048) {
                                host.udp_replies.push_back(std::move(rep));
                                host.notify_tx();
                            }
                        }
                        (void)decoder.consume();
                    } else if (feed.status != net::DatagramStatus::incomplete) {
                        flow->proxy_failed = true;
                        co_return capy::results<>{};
                    }
                }
            }
            flow->proxy_failed = true;
            co_return capy::results<>{};
        }

        template<class Impl, class Bridge>
        static auto resolve_udp_alias(Impl& host, Bridge& bridge, typename Impl::UdpAliases& aliases, udp::FlowId id,
            std::uint64_t token, std::shared_ptr<typename Impl::UdpAliasFlow> flow, net::UdpEndpoint source,
            std::vector<std::uint8_t> payload, Clock::time_point received) -> capy::task<> {
            auto deadline = received + std::chrono::seconds(10);
            auto target = co_await find_udp_alias_target(host, *flow, source, payload, received, deadline);
            if (flow->session.closed || host.stop_flag.load(std::memory_order_acquire)) {
                drop_pending_packets(bridge, id, *flow);
                co_return;
            }
            if (target && target->outbound >= 2 && Clock::now() < deadline && host.routing.has_packet_outbound(target->outbound)) {
                flow->tunnel = host.routing.open_packet_tunnel(flow->session, target->outbound);
                if (flow->tunnel && flow->tunnel->transport().kind == net::PacketTransportKind::framed) {
                    flow->outbound = target->outbound;
                    flow->framing = flow->tunnel->transport().framing;
                    flow->needs_uot_request = flow->tunnel->transport().needs_uot_request;
                    flow->proxy_target = target->proxy_target;
                    flow->session.record_traffic_route(
                        {target->ordered ? relay::TrafficRouteMode::ordered : relay::TrafficRouteMode::indexed,
                         target->outbound, target->rule, {}, target->direct_target.port ? target->direct_target : flow->alias},
                        relay::ConnectPath::dialing);
                    std::stop_callback cancel_cb(flow->session.stop.get_token(), [&]() noexcept {
                        flow->proxy_failed = true;
                        flow->tx_work.set();
                        if (flow->tunnel) flow->tunnel->cancel();
                    });
                    bool connected = (co_await flow->tunnel->connect(flow->proxy_target, deadline)) == relay::PacketConnectResult::connected &&
                        Clock::now() < deadline && !flow->session.closed && !host.stop_flag.load(std::memory_order_acquire);
                    if (connected && flow->needs_uot_request) {
                        auto req = uot::encode_request({false, flow->proxy_target});
                        connected = req && (co_await flow->tunnel->send(*req)) && Clock::now() < deadline && !flow->session.closed;
                    }
                    if (connected) {
                        auto first_wire = net::encode_datagram(flow->framing, flow->proxy_target, payload);
                        if (first_wire && bridge.complete(id, token, true, now_ms())) {
                            flow->proxy_ready = true;
                            flow->session.select_traffic_path(relay::ConnectPath::tunnel);
                            flow->session.relaying = true;
                            flow->session.touched = Clock::now();
                            flow->tx_queue.push_back({std::move(*first_wire), payload.size(), received + std::chrono::seconds(10)});
                            while (!flow->pending_packets.empty()) {
                                auto queued = std::move(flow->pending_packets.front());
                                flow->pending_packets.pop_front();
                                flow->pending_bytes -= std::min(flow->pending_bytes, queued.payload.size());
                                auto wire = net::encode_datagram(flow->framing, flow->proxy_target, queued.payload);
                                bool qok = wire && flow->tx_queue.size() < 64;
                                if (qok) flow->tx_queue.push_back({std::move(*wire), queued.payload.size(), Clock::now() + std::chrono::seconds(10)});
                                if (queued.token) (void)bridge.complete(id, queued.token, qok, now_ms());
                            }
                            flow->tx_work.set();
                            (void)co_await capy::when_all(
                                alias_proxy_writer(host, flow),
                                alias_proxy_reader(host, flow->alias.family == 6, id, flow));
                            if (auto it = aliases.find(id); it != aliases.end() && it->second == flow) retire_udp_alias(aliases, id);
                            co_return;
                        }
                    }
                }
            } else if (target && target->outbound == 0 && Clock::now() < deadline) {
                flow->target = target->direct_target;
                flow->session.record_traffic_route(
                    {target->ordered ? relay::TrafficRouteMode::ordered : relay::TrafficRouteMode::indexed,
                     0, target->rule, {}, target->direct_target},
                    relay::ConnectPath::direct);
                auto sent = flow->socket.send(target->direct_target, payload);
                if (sent && bridge.complete(id, token, true, now_ms())) {
                    flow->session.relaying = true;
                    flow->session.touched = Clock::now();
                    host.events.watch_udp(flow->socket.native_handles(), {flow->alias.family == 6, true, id});
                    flow->session.count_traffic(true, payload.size(), false);
                    while (!flow->pending_packets.empty()) {
                        auto queued = std::move(flow->pending_packets.front());
                        flow->pending_packets.pop_front();
                        flow->pending_bytes -= std::min(flow->pending_bytes, queued.payload.size());
                        bool qsent = flow->socket.send(target->direct_target, queued.payload).has_value();
                        bool ok = queued.token ? bridge.complete(id, queued.token, qsent, now_ms()).has_value() : true;
                        if (qsent && ok) {
                            flow->session.touched = Clock::now();
                            flow->session.count_traffic(true, queued.payload.size(), false);
                        }
                    }
                    co_return;
                }
            }
            host.events.unwatch_udp(flow->socket.native_handles());
            drop_pending_packets(bridge, id, *flow);
            (void)bridge.complete(id, token, false, now_ms());
            retire_udp_alias(aliases, id);
        }

        template<class Impl, class Bridge>
        static auto send_udp_alias(Impl& host, Bridge& bridge, typename Impl::UdpAliases& aliases, udp::FlowId id,
            std::uint64_t token, net::UdpEndpoint alias, net::UdpEndpoint source, std::span<std::uint8_t const> payload,
            Clock::time_point received, rules::IngressMetadata ingress) -> void {
            auto cur_snap = host.routing.current_route_snapshot();
            auto const cur_gen = cur_snap ? cur_snap->generation : std::uint64_t{0};
            auto const& cur_policy = cur_snap ? cur_snap->matcher : host.routing.routing_policy();
            auto const& cur_rm = cur_policy.runtime_mode();
            auto const cur_mode = cur_rm ? cur_rm->mode.load(std::memory_order_acquire) : rules::RouteMode::rule;
            auto const cur_global = (cur_rm && cur_mode == rules::RouteMode::global)
                ? cur_rm->global_outbound.load(std::memory_order_acquire) : std::size_t{0};
            if (auto existing = aliases.find(id); existing != aliases.end()) {
                auto& flow = *existing->second;
                bool const same_route = !flow.proxy_failed && !flow.session.closed &&
                    flow.route_generation == cur_gen && flow.route_mode == cur_mode &&
                    flow.global_outbound == cur_global;
                if (same_route && (flow.session.ingress == ingress || !flow.ready())) {
                    if (!flow.ready()) {
                        if (flow.alias == alias && enqueue_pending_packet(flow, token, payload)) return;
                        (void)bridge.complete(id, token, false, now_ms());
                        return;
                    }
                    if (flow.proxy_ready) {
                        bool sent = false;
                        if (flow.alias == alias && flow.tx_queue.size() < 64) {
                            if (auto wire = net::encode_datagram(flow.framing, flow.proxy_target, payload)) {
                                flow.tx_queue.push_back({std::move(*wire), payload.size(), received + std::chrono::seconds(10)});
                                flow.tx_work.set();
                                sent = true;
                            }
                        }
                        (void)bridge.complete(id, token, sent, now_ms());
                        return;
                    }
                    auto sent = flow.alias == alias && flow.socket.send(flow.target, payload);
                    if (sent) host.events.watch_udp(flow.socket.native_handles(), {flow.alias.family == 6, true, id});
                    if (bridge.complete(id, token, sent, now_ms()) && sent) {
                        flow.session.touched = Clock::now();
                        flow.session.count_traffic(true, payload.size(), false);
                    }
                    return;
                }
                host.events.unwatch_udp(flow.socket.native_handles());
                drop_pending_packets(bridge, id, flow);
                retire_udp_alias(aliases, id);
            }
            auto permit = host.routing.acquire_session();
            if (!permit) { (void)bridge.complete(id, token, false, now_ms()); return; }
            auto flow = std::make_shared<typename Impl::UdpAliasFlow>(host.routing.executor_context(), &host.udp_binding, alias);
            flow->route_generation = cur_gen;
            flow->route_mode = cur_mode;
            flow->global_outbound = cur_global;
            auto& session = flow->session;
            host.routing.attach_session(session, std::move(*permit), std::move(cur_snap));
            auto translated = dns::translate_fakeip_request(*session.fakeip, udp_alias_request(alias), session.fakeip_view);
            if (!translated || !translated->target) { (void)bridge.complete(id, token, false, now_ms()); return; }
            session.fakeip_target = std::move(translated->target);
            session.datagram_source = source;
            session.ingress = ingress;
            session.source_interface = host.device_name();
            session.begin_traffic(relay::TrafficProtocol::tun_udp, alias.port);
            session.select_traffic_path(relay::ConnectPath::direct);
            aliases.emplace(id, flow);
            capy::run_async(host.routing.executor_context().get_executor(), [] {},
                [&bridge, &aliases, id, token, flow](std::exception_ptr) noexcept {
                    if (!flow->session.closed) {
                        drop_pending_packets(bridge, id, *flow);
                        (void)bridge.complete(id, token, false, now_ms());
                        retire_udp_alias(aliases, id);
                    }
                })(resolve_udp_alias(host, bridge, aliases, id, token, flow, source, {payload.begin(), payload.end()}, received));
        }

        template<class Impl, class Bridge>
        static auto poll_udp_alias_one(Impl& host, Bridge& bridge, udp::FlowId id,
            typename Impl::UdpAliasFlow& flow, std::uint64_t now, std::span<std::uint8_t, 65536> bytes) -> bool {
            if (flow.session.closed || flow.proxy_failed) { (void)bridge.close(id, now); return false; }
            if (!flow.target.port || flow.proxy_ready) return false;
            bool progress = false;
            for (int k = 0; k < 4; ++k) {
                auto received = flow.socket.receive(bytes);
                if (!received || !*received) break;
                progress = true;
                if (!(**received).valid || (**received).source != flow.target) continue;
                auto payload = std::span(bytes).first((**received).size);
                auto wire = [&] {
                    if constexpr (std::same_as<Bridge, udp::RoutedBridge4>) {
                        udp::Endpoint4 source{{}, flow.alias.port};
                        std::copy_n(flow.alias.address.begin(), 4, source.address.begin());
                        return bridge.reply(id, source, payload, now);
                    } else return bridge.reply(id, udp::Endpoint6{flow.alias.address, flow.alias.port}, payload, now);
                }();
                if (wire && host.queue_udp_reply(std::move(*wire))) {
                    flow.session.touched = Clock::now();
                    flow.session.count_traffic(false, payload.size(), false);
                }
            }
            return progress;
        }

        template<class Impl, class Bridge>
        static auto poll_udp_alias_id(Impl& host, typename Impl::UdpAliases& aliases, Bridge& bridge, udp::FlowId id,
            std::uint64_t now, std::span<std::uint8_t, 65536> bytes) -> bool {
            auto it = aliases.find(id);
            return it != aliases.end() && poll_udp_alias_one(host, bridge, id, *it->second, now, bytes);
        }

        template<class Impl, class Bridge>
        static auto poll_udp_aliases(Impl& host, typename Impl::UdpAliases& aliases, Bridge& bridge, std::uint64_t now) -> bool {
            bool progress = false;
            std::array<std::uint8_t, 65536> bytes;
            for (auto it = aliases.begin(); it != aliases.end();) {
                auto const& [id, flow] = *it++;
                progress |= poll_udp_alias_one(host, bridge, id, *flow, now, bytes);
            }
            return progress;
        }
#endif
    };
}
