// TUN UDP input/output bridging, DNS hijack and reply dispatch.
export module cli.tun_udp;
import std;
import capy;
import cli.tun_fakeip;
import cli.tun_owner_lookup;
import cli.tun_udp_fragments;
import cli.tun_udp_proxy;
export import cli.tun_udp_quic;
export import cli.tun_udp_direct;
import dns.local_config;
import dns.message;
import net.datagram_frame;
import net.udp_dial;
import packet;
import packet.mux;
import platform.ip_address;
import relay;
import relay.dns_routing;
import rules;
import sniff.udp_quic;
import udp;
import udp.route;

export namespace cli::tun_enabled {
    struct TunUdpOps {
        using Clock = std::chrono::steady_clock;
        static constexpr auto request_timeout = std::chrono::seconds(10);

        template<class Impl>
        static auto answer_tun_dns(Impl& host, auto& bridge, auto remote, udp::FlowId flow, net::UdpEndpoint source,
            std::unique_ptr<relay::Session> session, dns::Bytes query, Clock::time_point deadline)
            -> capy::task<> {
            if (!session->closed) session->count_traffic(true, query.size(), false);
            if (!host.dns_detours_configured_) host.configure_dns_detours();
            auto answer = co_await relay::hijack_dns_query(*session, host.routing.executor_context(), query, source, deadline);
            if (!answer || session->closed) co_return;
            auto packet = bridge.reply(flow, remote, *answer, now_ms());
            if (packet && host.queue_udp_reply(std::move(*packet)))
                session->count_traffic(false, answer->size(), false);
        }

        template<class Impl, class Bridge, class DirectMap, class ProxyMap>
        static auto dispatch_udp_batch(Impl& host, bool is_v6, Bridge& bridge, DirectMap& direct_map, ProxyMap& proxy_map,
            udp::FlowId flow, UdpQuicFlowKey const& key, std::span<UdpDatagramRef const> batch, std::uint64_t now,
            sniff::QuicProbeResult const* pre_sniffed_quic, bool allow_defer) -> void {
            if (batch.empty()) return;
            auto const& first = batch.front();
            auto complete_all = [&](bool ok) {
                for (auto const& pkt : batch) if (pkt.token) (void)bridge.complete(flow, pkt.token, ok, now);
            };
            net::UdpEndpoint client_ep{static_cast<std::uint8_t>(is_v6 ? 6 : 4), key.dst_ip, key.dst_port};
            net::UdpEndpoint dial_ep = client_ep;
            net::UdpEndpoint source{client_ep.family, key.src_ip, key.src_port};
            auto remote = [&] {
                if constexpr (std::same_as<Bridge, udp::RoutedBridge6>) return udp::Endpoint6{key.dst_ip, key.dst_port};
                else { udp::Endpoint4 ep{{}, key.dst_port}; std::copy_n(key.dst_ip.begin(), 4, ep.address.begin()); return ep; }
            }();
            auto const& ingress = first.ingress;
            auto received = first.received, deadline = received + request_timeout;
            auto direct = direct_map.find(flow); auto tunnels = proxy_map.find(flow);
            auto snapshot = host.routing.current_route_snapshot();
            if (!snapshot) snapshot = direct != direct_map.end() ? direct->second->route :
                tunnels != proxy_map.end() ? tunnels->second.front()->session.route_snapshot : std::shared_ptr<relay::RouteSnapshot const>{};
            auto const cur_gen = snapshot ? snapshot->generation : std::uint64_t{0};
            auto const* ordered = snapshot ? (snapshot->ordered ? &*snapshot->ordered : nullptr) : host.routing.ordered_routing_policy();
            if (ordered && !ordered->udp) { complete_all(false); return; }
#ifdef NEXUS_ENABLE_FAKEIP
            if (allow_defer && batch.size() == 1 && host.routing.protects_fakeip(std::span(client_ep.address).first(is_v6 ? 16 : 4))) {
                auto& aliases = is_v6 ? host.udp6_aliases : host.udp4_aliases;
                TunFakeIpOps::send_udp_alias(host, bridge, aliases, flow, first.token, client_ep, source,
                    first.payload, received, ingress, now);
                return;
            }
#endif
            auto const& policy = snapshot ? snapshot->matcher : host.routing.routing_policy();
            auto const& mode_state = policy.runtime_mode();
            auto cur_mode = mode_state ? mode_state->mode.load(std::memory_order_acquire) : rules::RouteMode::rule;
            auto cur_global = (mode_state && cur_mode == rules::RouteMode::global) ? mode_state->global_outbound.load(std::memory_order_acquire) : std::size_t{0};
            auto dst_bytes = std::span(client_ep.address).first(is_v6 ? 16 : 4);
            bool const allow_cache_lookup = !policy.uses_dns_context()
                && (!ordered || !ordered->program.uses_dns_context())
#ifdef NEXUS_ENABLE_FAKEIP
                && !host.routing.protects_fakeip(dst_bytes)
#endif
                ;
            bool can_cache_route = allow_cache_lookup;
            std::optional<std::size_t> cached_out;
            std::shared_ptr<typename Impl::UdpProxyFlow> cached_pf;
            if (allow_cache_lookup) {
                if (direct != direct_map.end() && direct->second->cached_route.matches(client_ep, ingress, cur_mode, cur_global, cur_gen))
                    cached_out = direct->second->cached_route.outbound;
                else if (tunnels != proxy_map.end()) for (auto const& owner : tunnels->second)
                    if (!owner->failed && owner->cached_route.matches(client_ep, ingress, cur_mode, cur_global, cur_gen)) {
                        cached_out = owner->cached_route.outbound; cached_pf = owner; break;
                    }
            }
            UdpQuicObservation observation{key, first, cur_gen, now, host.cfg.udp_idle_ms};
            if (ordered && !cached_out) {
                if (direct != direct_map.end()) observation.inspect(direct->second->cached_route);
                if (tunnels != proxy_map.end()) for (auto const& owner : tunnels->second)
                    if (!owner->failed) observation.inspect(owner->cached_route);
            }
            std::size_t out_idx = 0;
            std::optional<std::size_t> route_rule;
            std::optional<TunOwnerInfo> owner_info;
            auto apply_owner_session = [&](relay::Session& s) {
                if (!owner_info) return;
                if (owner_info->uid) s.source_uid = owner_info->uid;
                if (owner_info->gid) s.source_gid = owner_info->gid;
                if (!owner_info->process_path.empty() || !owner_info->process_paths.empty() || !owner_info->user.empty() || !owner_info->package_name.empty()) {
                    auto& ex = s.ensure_mutable_extras();
                    if (!owner_info->process_paths.empty()) ex.set_process_paths(owner_info->process_paths);
                    else if (!owner_info->process_path.empty()) ex.process_path = owner_info->process_path;
                    if (!owner_info->user.empty()) ex.source_user = owner_info->user;
                    if (!owner_info->package_name.empty()) ex.package_name = owner_info->package_name;
                }
            };
            if (cached_out) {
                out_idx = *cached_out;
            } else {
                std::string dst_text_buf;
                auto dst_host = [&]() -> std::string_view {
                    if (!policy.has_distribution()) return {};
                    if (dst_text_buf.empty()) {
                        if constexpr (sizeof(remote.address) == 16) dst_text_buf = platform::format_ipv6(remote.address);
                        else dst_text_buf = platform::format_ipv4(remote.address);
                    }
                    return dst_text_buf;
                };
                auto source_bytes = std::span(key.src_ip).first(is_v6 ? 16 : 4);
                owner_info = lookup_tun_owner_cached(host.udp_owner_cache, now, source_bytes, key.src_port,
                    dst_bytes, remote.port, policy, ordered, host.routing.find_process());
                auto apply_owner = [&](auto& target) {
                    if (!owner_info) return;
                    if (owner_info->uid) target.source_uid = owner_info->uid;
                    if (owner_info->gid) target.source_gid = owner_info->gid;
                    if (!owner_info->process_path.empty()) target.process_path = owner_info->process_path;
                    if (!owner_info->process_paths.empty()) target.process_paths = std::span<std::string const>(owner_info->process_paths);
                    if (!owner_info->user.empty()) target.source_user = owner_info->user;
                    if (!owner_info->package_name.empty()) target.package_name = owner_info->package_name;
                };
                auto const* active_dns = (snapshot && snapshot->dns_disabled) ? nullptr
                    : ((snapshot && snapshot->dns_runtime)
                        ? &snapshot->dns_runtime->routing
                        : (host.initial_dns_routing ? &*host.initial_dns_routing : nullptr));
                static relay::DnsRouting const empty_dns_routing{};
                std::optional<std::size_t> selected;
                auto ov = policy.mode_override(dst_host(), true);
                if (ordered && (!ov || ordered->program.has_dns_hijack())) {
                    dns::Address rev_addr{};
                    rev_addr.size = is_v6 ? 16 : 4;
                    std::copy_n(client_ep.address.begin(), rev_addr.size, rev_addr.bytes.begin());
                    auto rev_view = (snapshot && snapshot->dns && snapshot->dns->view) ? *snapshot->dns->view : std::uint64_t{0};
                    std::uint32_t flow_idle_ms = 0;
                    auto prog_in = ingress.apply(rules::ProgramInput{.port = remote.port, .network = rules::Network::udp,
                        .source_port = key.src_port, .source_ip_bytes = source_bytes, .inbound = policy.inbound(), .source_interface = host.device_name(),
                        .route_mode = cur_mode, .ip_bytes = dst_bytes});
                    apply_owner(prog_in);
                    relay::StackDnsContextScratch dns_scratch;
                    std::shared_ptr<dns::LocalSnapshot const> local_dns_snap;
                    if (ordered->program.uses_dns_context()) {
                        local_dns_snap = dns::system_local_snapshots().acquire();
                        dns_scratch.populate_program(prog_in, active_dns ? *active_dns : empty_dns_routing,
                            local_dns_snap ? &local_dns_snap->config : nullptr);
                    }
                    auto default_idle = static_cast<std::uint32_t>(std::min<std::uint64_t>(host.cfg.udp_idle_ms, 3600000));
                    std::unique_ptr<sniff::QuicProbe> waiting_probe;
                    std::chrono::milliseconds waiting_timeout{};
                    bool ordered_cacheable = false;
                    auto action = TunUdpProxyOps::route_ordered_udp(first.payload, prog_in,
                        *ordered, received, deadline, host.routing.reverse_cache_ptr(), rev_addr, rev_view,
                        default_idle, &flow_idle_ms, pre_sniffed_quic,
                        (allow_defer && !pre_sniffed_quic) ? &waiting_probe : nullptr,
                        (allow_defer && !pre_sniffed_quic) ? &waiting_timeout : nullptr,
                        can_cache_route ? &ordered_cacheable : nullptr, &route_rule, &observation);
                    if (waiting_probe) {
                        if (TunUdpQuicOps::try_defer(host, key, flow, first, waiting_probe, waiting_timeout, deadline,
                                ordered->sniff_max_packets, ordered->sniff_max_bytes, ordered->sniff_max_flows))
                            return;
                        sniff::QuicProbeResult const fallback_quic{};
                        deadline = received + request_timeout; flow_idle_ms = 0; ordered_cacheable = false;
                        action = TunUdpProxyOps::route_ordered_udp(first.payload, prog_in,
                            *ordered, received, deadline, host.routing.reverse_cache_ptr(), rev_addr, rev_view,
                            default_idle, &flow_idle_ms, &fallback_quic, nullptr, nullptr, nullptr, &route_rule);
                    }
                    can_cache_route = can_cache_route && ordered_cacheable;
                    if (flow_idle_ms && !ov) { observation.idle = flow_idle_ms; (void)bridge.set_flow_idle_ms(flow, flow_idle_ms); }
                    if (action && action->kind == rules::ProgramActionKind::reject) {
                        if (!ov) {
                            complete_all(false);
                            bool drop = relay::global_reject_storm_guard().should_drop(action->reject_method, action->reject_no_drop);
                            if (!first.fragmented && !drop && !first.raw_packet.empty()) TunUdpProxyOps::reject_tun_udp(host, first.raw_packet, now);
                            return;
                        }
                    } else if (action && action->kind == rules::ProgramActionKind::hijack_dns) {
                        bool completed = false;
                        for (auto const& pkt : batch) {
                            auto slot = host.routing.acquire_session();
                            if (!slot) { if (pkt.token) (void)bridge.complete(flow, pkt.token, false, now); continue; }
                            bool token_completed = false;
                            try {
                                auto session = std::make_unique<relay::Session>(host.routing.executor_context());
                                host.routing.attach_session(*session, std::move(*slot), snapshot);
                                session->source_interface = host.device_name(); session->datagram_source = source;
                                apply_owner_session(*session);
                                session->begin_traffic(relay::TrafficProtocol::tun_udp, remote.port);
                                bool ok = pkt.token ? bridge.complete(flow, pkt.token, true, now).has_value() : completed;
                                if (pkt.token) { token_completed = true; if (ok) completed = true; }
                                if (ok) capy::run_async(host.routing.executor_context().get_executor(), [] {}, [](std::exception_ptr) noexcept {})(
                                    answer_tun_dns(host, bridge, remote, flow, source, std::move(session),
                                        dns::Bytes(pkt.payload.begin(), pkt.payload.end()), deadline));
                            } catch (...) { if (pkt.token && !token_completed) (void)bridge.complete(flow, pkt.token, false, now); }
                        }
                        return;
                    }
                    if (ov) selected = ov;
                    else if (action) {
                        selected = action->outbound;
                        dial_ep.port = action->dial_port;
                        if (action->dial_address) dial_ep.address = action->dial_address->bytes;
                    }
                    if (!selected || Clock::now() >= deadline) { complete_all(false); return; }
                } else if (ov) {
                    selected = ov;
                } else {
                    auto minput = ingress.apply(rules::MatchInput{.port = remote.port, .network = rules::Network::udp,
                        .source_port = key.src_port, .source_ip_bytes = source_bytes, .source_interface = host.device_name()});
                    if (policy.has_distribution()) minput.ip = dst_host();
                    else minput.ip_bytes = dst_bytes;
                    apply_owner(minput);
                    relay::StackDnsContextScratch dns_scratch;
                    std::shared_ptr<dns::LocalSnapshot const> local_dns_snap;
                    if (policy.uses_dns_context()) {
                        local_dns_snap = dns::system_local_snapshots().acquire();
                        dns_scratch.populate_route(minput, active_dns ? *active_dns : empty_dns_routing,
                            local_dns_snap ? &local_dns_snap->config : nullptr);
                    }
                    auto match = policy.match_with_rule(minput);
                    if (match) { selected = match->outbound; route_rule = match->rule; }
                }
                if (!selected) { complete_all(false); return; }
                out_idx = policy.choose_outbound(*selected, dst_host(), true);
            }
            if (out_idx == 1) {
                complete_all(false);
                if (!first.fragmented && !first.raw_packet.empty()) TunUdpProxyOps::reject_tun_udp(host, first.raw_packet, now);
                return;
            }
            if (out_idx >= 2) {
                if (!host.routing.has_packet_outbound(out_idx)) { complete_all(false); return; }
                net::ProxyAddress pa{};
                pa.family = is_v6 ? net::ProxyAddressFamily::ipv6 : net::ProxyAddressFamily::ipv4;
                pa.length = is_v6 ? 16 : 4; pa.port = dial_ep.port;
                std::copy_n(dial_ep.address.begin(), pa.length, pa.bytes.begin());
                std::shared_ptr<typename Impl::UdpProxyFlow> pf = std::move(cached_pf);
                if (!pf && tunnels != proxy_map.end()) {
                    auto found = std::ranges::find_if(tunnels->second, [&](auto const& owner) {
                        return !owner->failed && owner->outbound == out_idx && (!owner->tunnel->fixed_peer() || owner->first_target == pa);
                    });
                    if (found != tunnels->second.end()) pf = *found;
                    else if (tunnels->second.size() >= 32) { complete_all(false); return; }
                }
                if (!pf) {
                    auto lease_opt = host.routing.acquire_session();
                    if (!lease_opt) { complete_all(false); return; }
                    pf = std::make_shared<typename Impl::UdpProxyFlow>(host.routing.executor_context());
                    pf->outbound = out_idx; pf->connect_deadline = deadline;
                    host.routing.attach_session(pf->session, std::move(*lease_opt), std::move(snapshot));
                    pf->session.datagram_source = source;
                    apply_owner_session(pf->session);
                    pf->session.begin_traffic(relay::TrafficProtocol::tun_udp, client_ep.port);
                    pf->session.record_traffic_route(
                        {ordered ? relay::TrafficRouteMode::ordered : relay::TrafficRouteMode::indexed, out_idx, route_rule, {}, dial_ep},
                        relay::ConnectPath::dialing);
                    pf->tunnel = host.routing.open_packet_tunnel(pf->session, out_idx);
                    if (!pf->attach_packets()) {
                        pf->session.close(); complete_all(false); return;
                    }
                    pf->first_target = pa;
                    proxy_map[flow].push_back(pf);
                    capy::run_async(host.routing.executor_context().get_executor(), [] {}, [pf](std::exception_ptr) noexcept { pf->failed = true; })(
                        TunUdpProxyOps::run_udp_proxy(host, is_v6, flow, pf));
                } else if (snapshot && pf->session.route_snapshot != snapshot) pf->session.route_snapshot = std::move(snapshot);
                if (!cached_out) {
                    if (can_cache_route) pf->cached_route.set_route(client_ep, ingress, cur_mode, cur_global, out_idx, cur_gen);
                    else pf->cached_route.valid = false;
                }
                if (ordered && !cached_out) pf->cached_route.record_override(dial_ep, client_ep);
                bool any_sent = false;
                for (auto const& pkt : batch) {
                    if (pf->tx_queue.full()) break;
                    auto until = std::min(deadline, pkt.received + request_timeout);
                    any_sent |= pf->enqueue(pa, pkt.payload, until, dial_ep);
                }
                if (any_sent) { observation.remember(pf->cached_route); pf->work.set(); }
                complete_all(any_sent);
                return;
            }
            auto it = direct;
            if (it == direct_map.end()) {
                if (TunUdpProxyOps::is_self_loop_udp(source, dial_ep, std::nullopt)) {
                    ++host.udp_self_loop_drops;
                    complete_all(false); return;
                }
                auto traffic = host.routing.track_traffic(relay::TrafficProtocol::tun_udp, relay::ConnectPath::direct, source, client_ep.port, true);
                // The inherited profile includes the TUN mark as well as the direct outbound's socket policy.
                auto const& binding = host.routing.direct_socket_options().binding;
                it = direct_map.emplace(flow, std::make_shared<typename Impl::UdpDirectFlow>(
                    &binding, source.port, std::move(traffic), std::move(snapshot))).first;
            } else if (snapshot && it->second->route != snapshot) it->second->route = std::move(snapshot);
            if (!cached_out) {
                if (can_cache_route) it->second->cached_route.set_route(client_ep, ingress, cur_mode, cur_global, 0, cur_gen);
                else it->second->cached_route.valid = false;
            }
            if (ordered && !cached_out) it->second->cached_route.record_override(dial_ep, client_ep);
            std::optional<net::UdpEndpoint> local_ep;
            for (auto const& bound : it->second->socket.local_endpoints())
                if (bound && TunUdpProxyOps::is_self_loop_udp(source, dial_ep, bound)) { local_ep = *bound; break; }
            if (TunUdpProxyOps::is_self_loop_udp(source, dial_ep, local_ep)) { ++host.udp_self_loop_drops; complete_all(false); return; }
            if (it->second->socket.needs_protection(dial_ep)) {
                TunUdpDirectOps::start(host, it->second, flow, key, dial_ep, batch, observation, deadline);
                return;
            }
            bool any_sent = false;
            for (auto const& pkt : batch) if (it->second->socket.send(dial_ep, pkt.payload).has_value()) {
                any_sent = true; it->second->traffic.count(true, pkt.payload.size(), false);
            }
            if (any_sent) observation.remember(it->second->cached_route);
            if (any_sent) host.events.watch_udp(it->second->socket.native_handles(), {is_v6, false, flow});
            complete_all(any_sent);
        }

        template<class Impl>
        static auto replay_quic_batch(Impl& host, bool is_v6, udp::FlowId flow, UdpQuicFlowKey const& key,
            std::span<UdpDatagramRef const> refs, std::uint64_t now, sniff::QuicProbeResult const& quic) -> void {
            if (is_v6)
                dispatch_udp_batch(host, true, *host.udp6, host.udp6_direct, host.udp6_proxy, flow, key, refs, now, &quic, false);
            else
                dispatch_udp_batch(host, false, *host.udp4, host.udp4_direct, host.udp4_proxy, flow, key, refs, now, &quic, false);
        }

        template<class Impl>
        static auto process_udp_inputs(Impl& host, std::uint64_t now) -> bool {
            TunUdpDirectOps::drain(host, now);
            host.udp_fragments.expire(Clock::time_point(std::chrono::milliseconds(now)));
            bool moved = false;
            auto replay = &replay_quic_batch<Impl>;
            for (int k = 0; k < 16; ++k) {
                bool fragmented = false;
                auto pkt = TunUdpDirectOps::receive(host, fragmented);
                if (!pkt || !*pkt) break;
                moved = true;
                if ((**pkt).empty()) continue;
                auto raw_ver = (**pkt)[0] >> 4;
                if ((raw_ver == 4 && (**pkt).size() >= 28 && (**pkt)[9] == 1) ||
                    (raw_ver == 6 && (**pkt).size() >= 48 && ((**pkt)[6] == 58 || (**pkt)[6] == 0 || (**pkt)[6] == 60))) {
                    if (TunUdpProxyOps::handle_tun_icmp(host, **pkt)) continue;
                }
                if (!fragmented && TunUdpFragments::fragmented(**pkt)) {
                    fragmented = true;
                    auto whole = host.udp_fragments.feed(**pkt, Clock::now());
                    if (!whole) continue;
                    **pkt = std::move(*whole);
                }
                auto ver = (**pkt)[0] >> 4;
                auto submit = [&](bool is_v6, auto& bridge, auto& direct_map, auto& proxy_map,
                                  auto const& parsed, UdpQuicFlowKey const& key) {
                    auto prep = bridge.prepare_parsed(parsed, now);
                    std::optional<sniff::QuicProbeResult> retry_quic;
                    if (!prep) {
                        if (!TunUdpQuicOps::is_send_in_progress(prep.error())) return;
                        if (TunUdpDirectOps::defer(host, key, **pkt, fragmented)) return;
                        if (!TunUdpQuicOps::handle_send_in_progress(host, key, parsed.payload, **pkt, fragmented,
                                parsed.dscp, now, retry_quic, replay))
                            return;
                        prep = bridge.prepare_parsed(parsed, now);
                        if (!prep) {
                            if (TunUdpQuicOps::is_send_in_progress(prep.error())) TunUdpDirectOps::defer(host, key, **pkt, fragmented);
                            return;
                        }
                    } else if (!host.udp_quic_pending.empty()) {
                        if (auto stale = host.udp_quic_pending.take(key)) {
                            sniff::QuicProbeResult const fallback{};
                            TunUdpQuicOps::finalize(host, *stale, fallback, now, replay);
                        }
                    }
                    net::UdpEndpoint source{static_cast<std::uint8_t>(is_v6 ? 6 : 4), key.src_ip, key.src_port};
                    auto received = Clock::now();
                    auto ingress = host.routing.transparent_metadata(source, parsed.dscp);
                    UdpDatagramRef ref{prep->token, parsed.payload, **pkt, fragmented, parsed.dscp, received, ingress};
                    dispatch_udp_batch(host, is_v6, bridge, direct_map, proxy_map, prep->flow, key, std::span(&ref, 1),
                        now, retry_quic ? &*retry_quic : nullptr, !retry_quic.has_value());
                };
                if (ver == 4) {
                    if (auto parsed = packet::parse_udp4(**pkt)) {
                        UdpQuicFlowKey key{false, {}, parsed->source_port, {}, parsed->destination_port};
                        std::ranges::copy(parsed->source, key.src_ip.begin());
                        std::ranges::copy(parsed->destination, key.dst_ip.begin());
                        submit(false, *host.udp4, host.udp4_direct, host.udp4_proxy, *parsed, key);
                    }
                } else if (ver == 6) {
                    if (auto parsed = packet::parse_udp6(**pkt)) {
                        UdpQuicFlowKey key{true, parsed->source, parsed->source_port, parsed->destination, parsed->destination_port};
                        submit(true, *host.udp6, host.udp6_direct, host.udp6_proxy, *parsed, key);
                    }
                }
            }
            return moved;
        }

        template<class Impl>
        static auto poll_udp_outputs(Impl& host, std::uint64_t now) -> bool {
            auto replay = &replay_quic_batch<Impl>;
            bool moved = TunUdpQuicOps::sweep(host, now, replay);
            if (now != host.last_udp_expire_ms) {
                host.last_udp_expire_ms = now;
                (void)host.udp4->expire(now);
                (void)host.udp6->expire(now);
            }
            bool const has_direct_or_alias = !host.udp4_direct.empty() || !host.udp6_direct.empty()
#ifdef NEXUS_ENABLE_FAKEIP
                || !host.udp4_aliases.empty() || !host.udp6_aliases.empty()
#endif
                ;
            moved |= host.udp_reply_fragments.flush(host.udp_link, host.cfg.mtu);
            if (host.udp_reply_fragments.blocked()) return moved;
            if (!has_direct_or_alias) return host.drain_udp_replies(now) || moved;
            bool const proxy_first = !host.udp_replies.empty() && host.proxy_replies_first;
            if (!host.udp_replies.empty()) host.proxy_replies_first = !proxy_first;
            if (proxy_first) moved |= host.drain_udp_replies(now);
            if (!host.udp_reply_fragments.blocked()) {
                auto buf = host.udp_rx_buffer();
                auto drain_one = [&](auto& bridge, udp::FlowId flow, auto& sock) {
                    if (sock.traffic.close_requested()) { (void)bridge->close(flow, now); return; }
                    for (int k = 0; k < 4 && !host.udp_reply_fragments.blocked(); ++k) {
                        auto pkt = sock.socket.receive(buf);
                        if (!pkt || !*pkt) break;
                        moved = true;
                        auto reply_src = sock.cached_route.translate_reply_source((**pkt).source);
                        std::expected<packet::Bytes, udp::BridgeError> built;
                        if constexpr (std::same_as<decltype(*bridge), udp::RoutedBridge4&>) {
                            udp::Endpoint4 rep{{}, reply_src.port};
                            std::copy_n(reply_src.address.begin(), 4, rep.address.begin());
                            built = bridge->reply(flow, rep, buf.first((**pkt).size), now);
                        } else {
                            udp::Endpoint6 rep{reply_src.address, reply_src.port};
                            built = bridge->reply(flow, rep, buf.first((**pkt).size), now);
                        }
                        if (built && host.queue_udp_reply(std::move(*built))) {
                            sock.cached_route.learn_quic_reply(reply_src, buf.first((**pkt).size));
                            sock.traffic.count(false, (**pkt).size, false);
                        }
                    }
                };
                if (host.events.has_udp_epoll()) {
                    auto tp = std::chrono::steady_clock::now();
                    if (host.close_wake_.exchange(false, std::memory_order_acq_rel) || tp >= host.next_udp_sweep) {
                        host.next_udp_sweep = tp + std::chrono::milliseconds(50);
                        for (auto it = host.udp4_direct.begin(); it != host.udp4_direct.end();) { auto const& [id, s] = *it++; if (s->traffic.close_requested()) (void)host.udp4->close(id, now); }
                        for (auto it = host.udp6_direct.begin(); it != host.udp6_direct.end();) { auto const& [id, s] = *it++; if (s->traffic.close_requested()) (void)host.udp6->close(id, now); }
#ifdef NEXUS_ENABLE_FAKEIP
                        for (auto it = host.udp4_aliases.begin(); it != host.udp4_aliases.end();) { auto const& [id, s] = *it++; if (s->session.closed || s->proxy_failed) (void)host.udp4->close(id, now); }
                        for (auto it = host.udp6_aliases.begin(); it != host.udp6_aliases.end();) { auto const& [id, s] = *it++; if (s->session.closed || s->proxy_failed) (void)host.udp6->close(id, now); }
#endif
                    }
                    host.events.drain_ready_udp([&](auto key) {
#ifdef NEXUS_ENABLE_FAKEIP
                        if (key.is_alias) {
                            if (key.is_v6) moved |= TunFakeIpOps::poll_udp_alias_id(host, host.udp6_aliases, *host.udp6, key.flow, now, buf);
                            else moved |= TunFakeIpOps::poll_udp_alias_id(host, host.udp4_aliases, *host.udp4, key.flow, now, buf);
                            return !host.udp_reply_fragments.blocked();
                        }
#endif
                        if (key.is_v6) { if (auto it = host.udp6_direct.find(key.flow); it != host.udp6_direct.end()) drain_one(host.udp6, key.flow, *it->second); }
                        else { if (auto it = host.udp4_direct.find(key.flow); it != host.udp4_direct.end()) drain_one(host.udp4, key.flow, *it->second); }
                        return !host.udp_reply_fragments.blocked();
                    });
                } else {
                    for (std::size_t n = 0; n < host.udp_groups && !host.udp_reply_fragments.blocked(); ++n) {
                        auto g = host.udp_group;
                        host.udp_group = (g + 1) % host.udp_groups;
                        if (g == 0) host.scan_udp_group(g, host.udp4_direct, [&](auto id, auto& s) { drain_one(host.udp4, id, s); });
                        if (g == 1) host.scan_udp_group(g, host.udp6_direct, [&](auto id, auto& s) { drain_one(host.udp6, id, s); });
#ifdef NEXUS_ENABLE_FAKEIP
                        if (g == 2) host.scan_udp_group(g, host.udp4_aliases, [&](auto id, auto& s) {
                            moved |= TunFakeIpOps::poll_udp_alias_one(host, *host.udp4, id, s, now, buf);
                        });
                        if (g == 3) host.scan_udp_group(g, host.udp6_aliases, [&](auto id, auto& s) {
                            moved |= TunFakeIpOps::poll_udp_alias_one(host, *host.udp6, id, s, now, buf);
                        });
#endif
                    }
                }
            }
            if (!proxy_first) moved |= host.drain_udp_replies(now);
            return moved;
        }
    };
}
