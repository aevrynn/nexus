module cli.tun_host;
import std;
import logging.cli;
import platform.network_state;
import containers.cache_index;
import containers.flat_hash_map;
import containers.inplace_vector;
import containers.ring_queue;
import config;
import cli.dns_fakeip_backend;
import cli.dns_transports;
import relay;
import relay.stream_relay;
import relay.tun_tcp_resets;
import socks5;
import uot;
import rules;
import net.udp_dial;
import net.datagram_frame;
import net.ordered_datagram;
import dns.message;
import dns.input_budget;
import sniff.udp_quic;
import sniff.tcp;
import sniff.tcp_io;
import sniff.route_tcp;
import platform.ip_address;
import platform.process_owner;
import platform.socket_options;
import platform.linux_random;
import platform.tun_bridge;
import packet;
import packet.mux;
import packet.tun_device;
import packet.tun_pump;
import packet.tun_network_plan;
import cli.tun_redirect_config;
import cli.tun_device_runtime;
import cli.tun_event_wait;
import packet.fd;
import tcp.connection;
import tcp.table;
import tcp.engine;
import udp;
import udp.route;
import cli.tun_fakeip;
import cli.tun_owner_lookup;
import cli.tun_tcp;
import cli.tun_tcp_dns;
import cli.tun_udp;
import cli.tun_udp_fragments;
import cli.tun_udp_proxy;
import cli.tun_udp_reply_fragments;
import capy;
import corosio;

namespace cli::tun_enabled {
    static std::mutex g_active_tun_mutex;
    static containers::FlatHashMap<relay::Server const*, TunHost*> g_active_tun_hosts;

    TunHost::TunHost(relay::Server& src, config::TunInbound opts, TunRedirectConfig redir,
        std::optional<relay::DnsRouting> initial_dns, void (*failure_wake)() noexcept, logging::Runtime const* logs)
        : redirect(redir), parent(src), cfg(std::move(opts)),
          initial_dns_routing(std::move(initial_dns)),
          link_limits{std::max<std::size_t>(cfg.mtu, 1500), 256, 512 * 1024},
          link(link_limits), tcp4_link(link_limits), udp_link(link_limits), tcp6_link(link_limits),
          mux(link, tcp4_link, udp_link, tcp6_link, true, true), failure_wake_(failure_wake), logs_(logs) {
        if (logs_) routing.set_tun_observer({logs_, &TunTcpOps::report_setup, &TunTcpOps::report_unanswered});
    }

    TunHost::~TunHost() { stop(); }

    auto TunHost::record_failure(std::string msg) -> void {
        {
            std::lock_guard lock(failure_mutex);
            if (failure_msg) return;
            failure_msg = std::move(msg);
            failed_flag.store(true, std::memory_order_release);
        }
        if (failure_wake_) failure_wake_();
    }

    auto TunHost::udp_rx_buffer() -> std::span<std::uint8_t, 65536> {
        if (!udp_poll_buf) udp_poll_buf = std::make_unique_for_overwrite<std::uint8_t[]>(65536);
        return std::span<std::uint8_t, 65536>(udp_poll_buf.get(), 65536);
    }

    auto TunHost::next_iss(std::uint64_t now) noexcept -> std::uint32_t {
        std::uint64_t x = iss_key_[0] ^ (++iss_counter_ * 0x9e3779b97f4a7c15ull) ^ (now * 0xbf58476d1ce4e5b9ull);
        x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
        x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
        return static_cast<std::uint32_t>((x ^ (x >> 31)) ^ iss_key_[1]);
    }

    auto TunHost::notify_tx() noexcept -> void {
        tx_notify.store(true, std::memory_order_release);
        if (std::this_thread::get_id() == pump_thread_id_) { if (in_blocking_poll_) events.wake_local(); }
        else events.notify_async();
    }

    auto TunHost::queue_udp_reply(packet::Bytes bytes) -> bool {
        bool ok = udp_reply_fragments.send(udp_link, std::move(bytes), cfg.mtu);
        if (ok) notify_tx();
        return ok;
    }

    auto TunHost::drain_udp_replies(std::uint64_t now) -> bool {
        bool moved = false;
        for (int i = 0; i < 16 && !udp_replies.empty() && !udp_reply_fragments.blocked(); ++i) {
            auto rep = std::move(udp_replies.front());
            udp_replies.pop_front();
            moved = true;
            net::UdpEndpoint reply_src{static_cast<std::uint8_t>(rep.ipv6 ? 6 : 4), rep.source, rep.source_port};
            if (rep.owner) reply_src = rep.owner->cached_route.translate_reply_source(reply_src);
#ifdef NEXUS_ENABLE_FAKEIP
            if (rep.alias_owner) {
                // A route change can replace the alias without replacing the
                // NAT entry. Never inject an already queued reply into its successor.
                auto& aliases = rep.ipv6 ? udp6_aliases : udp4_aliases;
                auto it = aliases.find(rep.flow);
                if (it == aliases.end() || it->second != rep.alias_owner) continue;
            }
#endif
            std::expected<packet::Bytes, udp::BridgeError> built;
            if (!rep.ipv6) {
                udp::Endpoint4 src{{}, reply_src.port};
                std::copy_n(reply_src.address.begin(), 4, src.address.begin());
                built = udp4->reply(rep.flow, src, rep.payload, now);
            } else {
                udp::Endpoint6 src{reply_src.address, reply_src.port};
                built = udp6->reply(rep.flow, src, rep.payload, now);
            }
            if (built && queue_udp_reply(std::move(*built))) {
                if (rep.owner) {
                    rep.owner->cached_route.learn_quic_reply(reply_src, rep.payload);
                    rep.owner->session.touched = Clock::now();
                    rep.owner->session.count_traffic(false, rep.payload.size(), true);
                }
#ifdef NEXUS_ENABLE_FAKEIP
                else if (rep.alias_owner) { rep.alias_owner->session.touched = Clock::now(); rep.alias_owner->session.count_traffic(false, rep.payload.size(), true); }
#endif
            }
        }
        return moved;
    }

    template<bool IsV6>
    auto TunHost::step_tcp(std::uint64_t now, std::uint32_t iss) -> bool {
        auto& eng = [&]() -> auto& { if constexpr (IsV6) return *engine6; else return *engine4; }();
        auto& tbl = [&]() -> auto& { if constexpr (IsV6) return *table6; else return *table4; }();
        auto& flows = [&]() -> auto& { if constexpr (IsV6) return tcp6_flows; else return tcp4_flows; }();
        auto res = eng.step(now, iss);
        if (!res) return false;
        bool moved = res->input || res->delivered;
        if (res->id) {
            auto cid = *res->id;
            if (auto* conn = tbl.get(cid); conn && !conn->send_closed() && !tbl.is_detached(cid) && !flows.contains(cid) &&
                (conn->state() == tcp::ConnectionState::established || conn->state() == tcp::ConnectionState::peer_closed)) {
                if (draining_flag.load(std::memory_order_acquire))
                    TunTcpOps::reset_or_abort(*this, tbl, eng, cid, relay::TcpResetReason::drain);
                else {
                    auto slot = std::make_shared<TcpFlowSlot>();
                    flows.emplace(cid, slot);
                    capy::run_async(routing.executor_context().get_executor(), [] {}, [&tbl, &flows, cid, slot](std::exception_ptr) noexcept {
                        slot->closed = true; slot->wake(); if (flows.erase(cid)) (void)tbl.abort(cid);
                    })(TunTcpOps::handle_tcp<TunHost, IsV6>(*this, cid, slot));
                }
            }
        }
        auto svc = eng.service(now);
        if (svc && svc->output.delivered) moved = true;
        if (res->id) if (auto it = flows.find(*res->id); it != flows.end()) it->second->wake();
        if (svc && svc->id) if (auto it = flows.find(*svc->id); it != flows.end()) {
            if (svc->action == tcp::ServiceAction::reclaimed) it->second->closed = true;
            it->second->wake();
        }
        return moved;
    }

    auto TunHost::valid_output(packet::QueuedPacket const& output) const noexcept -> bool {
        if (output.generation && !output.generation->valid) return false;
        if (output.kind == packet::PacketKind::ordinary) return true;
        if (output.kind == packet::PacketKind::stateful_tcp_reset && !output.flow_id) return false;
        auto check = [&](std::optional<tcp::ConnectionId> cur) {
            return !cur || (output.kind == packet::PacketKind::stateful_tcp_reset && *cur == output.flow_id);
        };
        if (auto v = packet::parse_tcp4(output.bytes)) {
            std::swap(v->source, v->destination); std::swap(v->source_port, v->destination_port);
            return check(table4->find(*v));
        }
        if (auto v = packet::parse_tcp6(output.bytes)) {
            std::swap(v->source, v->destination); std::swap(v->source_port, v->destination_port);
            return check(table6->find(*v));
        }
        return false;
    }

    auto TunHost::device_name() const noexcept -> std::string_view { return device.device_name(); }

    auto TunHost::configure_dns_detours(bool hijacked) noexcept -> void {
        // A parked tunnel retains a session lease. Logging needs no idle capacity.
        bool const eligible = !routing.has_session_limit() && cfg.udp_idle_ms;
        dns_detours_configured_ = hijacked || !eligible;
        std::chrono::milliseconds limit{};
        if (hijacked && eligible && !stop_flag.load(std::memory_order_acquire) && !draining_flag.load(std::memory_order_acquire))
            limit = std::min<std::chrono::milliseconds>(TunUdpOps::request_timeout, std::chrono::milliseconds(cfg.udp_idle_ms));
        try { cli::configure_dns_detours(routing.executor_context(), limit, logs_, true); }
        catch (std::bad_alloc const&) {} // The query can proceed without idle reuse.
    }

    auto TunHost::init_engines_and_spawn() -> std::expected<void, std::string> {
        auto t4 = tcp::ConnectionTable::create(cfg.tcp_flows, cfg.tcp_buffer);
        auto t6 = tcp::ConnectionTable6::create(cfg.tcp_flows, cfg.tcp_buffer);
        if (!t4 || !t6) return std::unexpected("failed initializing TUN TCP tables");
        tcp4_flows.init(cfg.tcp_flows); tcp6_flows.init(cfg.tcp_flows);
        udp4_direct.init(cfg.tcp_flows); udp6_direct.init(cfg.tcp_flows);
        udp4_proxy.init(cfg.tcp_flows); udp6_proxy.init(cfg.tcp_flows);
#ifdef NEXUS_ENABLE_FAKEIP
        udp4_aliases.init(cfg.tcp_flows); udp6_aliases.init(cfg.tcp_flows);
#endif
        table4.emplace(std::move(*t4)); table6.emplace(std::move(*t6));
        engine4.emplace(tcp4_link, *table4, cfg.mtu);
        engine6.emplace(tcp6_link, *table6, cfg.mtu);
        auto map = cfg.udp_mapping == config::UdpNatBehavior::endpoint_independent ? udp::Mapping::endpoint_independent : (cfg.udp_mapping == config::UdpNatBehavior::address_dependent ? udp::Mapping::address_dependent : udp::Mapping::address_port_dependent);
        auto filtering = udp::Filtering::address_port_dependent;
        if (cfg.udp_filtering == config::UdpNatBehavior::address_dependent) filtering = udp::Filtering::address_dependent;
        if (cfg.udp_filtering == config::UdpNatBehavior::endpoint_independent) filtering = udp::Filtering::endpoint_independent;
        auto make_retire = [this]<bool V6>() noexcept -> udp::RetirementHandler {
            return {this, [](void* ctx, udp::FlowId id) noexcept {
                auto* h = static_cast<TunHost*>(ctx);
                auto& dir = [&]() -> auto& { if constexpr (V6) return h->udp6_direct; else return h->udp4_direct; }();
                auto& prx = [&]() -> auto& { if constexpr (V6) return h->udp6_proxy; else return h->udp4_proxy; }();
                if (auto it = dir.find(id); it != dir.end()) h->events.unwatch_udp(it->second->socket.native_handles());
                dir.erase(id);
#ifdef NEXUS_ENABLE_FAKEIP
                auto& ali = [&]() -> auto& { if constexpr (V6) return h->udp6_aliases; else return h->udp4_aliases; }();
                if (auto it = ali.find(id); it != ali.end()) h->events.unwatch_udp(it->second->socket.native_handles());
                TunFakeIpOps::retire_udp_alias(ali, id);
#endif
                if (auto it = prx.find(id); it != prx.end())
                    for (auto const& flow : it->second) { flow->failed = true; flow->work.set(); flow->cancel_packets(); }
            }};
        };
        auto r4 = make_retire.template operator()<false>(), r6 = make_retire.template operator()<true>();
        udp::Limits ul{cfg.tcp_flows, 32, cfg.udp_idle_ms};
        auto reply_mtu = cfg.udp_reply_fragment ? std::size_t{65575} : cfg.mtu;
        if (cfg.udp_reply_fragment && !udp_reply_fragments.seed())
            return std::unexpected("cannot initialize TUN fragment identification");
        udp4.emplace(map, filtering, ul, reply_mtu, r4);
        udp6.emplace(map, filtering, ul, reply_mtu, r6);
        return {};
    }

    auto TunHost::start_bridge_impl(std::shared_ptr<platform::ExternalTunBridge> bridge) -> std::expected<std::string, std::string> {
        if (stop_flag.load(std::memory_order_acquire) || std::exchange(start_attempted, true))
            return std::unexpected("TUN startup already attempted");
        struct Rollback { TunHost& host; bool started = false; ~Rollback() { if (!started) host.stop_internal(); } } rollback{*this};
        routing.inherit_routing(parent, 0, 1, cfg.socket_mark);
        if (auto ok = routing.prepare_routing(1, false); !ok) return std::unexpected(ok.error().message());
        if (auto ok = routing.activate_context(); !ok) return std::unexpected(ok.error().message());
        auto started = device.start_bridge(bridge, link, cfg.mtu);
        if (!started) return std::unexpected(started.error());
        if (auto err = init_engines_and_spawn(); !err) return std::unexpected(err.error());
        bridge_handle = std::move(bridge);
        events.start(routing.executor_context(), -1);
        routing.set_traffic_close_wake(this, [](void* ctx) noexcept {
            auto* h = static_cast<TunHost*>(ctx);
            h->close_wake_.store(true, std::memory_order_release);
            h->events.notify_async();
        });
        bridge_handle->set_wake_callback([](void* ctx) noexcept { static_cast<TunEventWait*>(ctx)->notify_async(); }, &events);
        worker = std::thread([this] { pump_loop(); });
        rollback.started = true;
        return *started;
    }

    auto TunHost::start_impl(std::optional<packet::PlatformTun> supplied) -> std::expected<std::string, std::string> {
        if (stop_flag.load(std::memory_order_acquire) || std::exchange(start_attempted, true))
            return std::unexpected("TUN startup already attempted");
        struct Rollback { TunHost& host; bool started = false; ~Rollback() { if (!started) host.stop_internal(); } } rollback{*this};
        auto name = device.start_platform_device(routing, parent, cfg, redirect, link, std::move(supplied));
        if (!name) return std::unexpected(std::move(name.error()));
        if (auto err = init_engines_and_spawn(); !err) return std::unexpected(err.error());
        if (auto st = device.activate_strict_policy(); !st) return std::unexpected(std::move(st.error()));
        events.start(routing.executor_context(), device.native_fd(), device.uring_fd(), device.read_wait_handle());
        events.watch_policy(device.policy_fd());
        routing.set_traffic_close_wake(this, [](void* ctx) noexcept {
            auto* h = static_cast<TunHost*>(ctx);
            h->close_wake_.store(true, std::memory_order_release);
            h->events.notify_async();
        });
        worker = std::thread([this] { pump_loop(); });
        rollback.started = true;
        return *name;
    }

    auto TunHost::pump_loop() noexcept -> void {
        pump_thread_id_ = std::this_thread::get_id();
        // A live DNS reload can introduce a detour before the first user-space hijack.
        if (logs_ && initial_dns_routing) configure_dns_detours(false);
        auto validate = [](void* ctx, packet::QueuedPacket const& out) noexcept {
            return static_cast<TunHost*>(ctx)->valid_output(out);
        };
        Clock::time_point next_policy_check{};
        bool const check_policy = device.has_policy_health() || cfg.auto_redirect;
        bool const poll_policy = check_policy && !events.has_policy_watch();
        try {
            while (!stop_flag.load(std::memory_order_acquire)) {
                bool policy_pending = false;
                if (check_policy && Clock::now() >= next_policy_check) {
                    std::expected<bool, std::string_view> policy{true};
                    // A live route-set update can wait for netlink acknowledgements.
                    // Keep forwarding packets until its transaction finishes.
                    {
                        std::unique_lock lock(policy_mutex, std::try_to_lock);
                        if (lock.owns_lock()) policy = device.poll_policy();
                    }
                    if (!policy || (cfg.auto_redirect && !routing.healthy())) {
                        record_failure(policy ? "TUN auto-redirect failed" : std::string(policy.error()));
                        break;
                    }
                    policy_pending = !*policy;
                    next_policy_check = policy_pending ? Clock::time_point{} : Clock::now() + std::chrono::milliseconds(100);
                }
                tx_notify.store(false, std::memory_order_relaxed);
                auto now = now_ms();
                if (pending_control.load(std::memory_order_acquire)) {
                    auto pending = pending_control.exchange(0, std::memory_order_acq_rel);
                    if (dns_detours_configured_ && !routing.has_session_limit())
                        retire_dns_detours(routing.executor_context(), (pending & drain_dns) != 0);
                    // Retire on the pump thread. Reuse both tables so late completions
                    // cannot match a newly allocated flow with the same tuple.
                    if (pending & reset_udp) {
                        if (!udp4->clear(now) || !udp6->clear(now)) {
                            record_failure("TUN UDP network reset failed");
                            break;
                        }
                        udp_quic_pending.clear();
                        udp_owner_cache.clear();
                        udp_fragments.clear();
                        udp_replies.clear();
                        udp_reply_fragments.clear();
                    }
                }
                bool active = false;
                for (int round = 0; round < 32; ++round) {
                    auto dev = device.step(validate, this);
                    if (dev.fatal_error) {
                        record_failure(dev.error_detail.empty() ? "TUN device error" : std::move(dev.error_detail));
                        stop_flag.store(true, std::memory_order_release);
                        break;
                    }
                    auto sw = mux.step();
                    if (!iss_seeded_ && (dev.input_delivered || (sw && sw->input_delivered))) {
                        if (!platform::secure_random(std::as_writable_bytes(std::span(iss_key_)))) {
                            record_failure("TUN random failure"); stop_flag.store(true, std::memory_order_release); break;
                        }
                        iss_seeded_ = true;
                    }
                    auto iss = iss_seeded_ ? next_iss(now) : std::uint32_t{0};
                    bool t4 = step_tcp<false>(now, iss);
                    bool t6 = step_tcp<true>(now, iss);
                    bool ui = TunUdpOps::process_udp_inputs(*this, now);
                    bool uo = TunUdpOps::poll_udp_outputs(*this, now);
                    bool moved = dev.input_delivered || dev.output_delivered || (sw && (sw->input_delivered || sw->output_delivered)) || t4 || t6 || ui || uo;
                    if (!moved) break;
                    active = true;
                }
                active_flows.store(tcp4_flows.size() + tcp6_flows.size() +
                    udp4_direct.size() + udp6_direct.size() +
                    udp4_proxy.size() + udp6_proxy.size()
#ifdef NEXUS_ENABLE_FAKEIP
                    + udp4_aliases.size() + udp6_aliases.size()
#endif
                    , std::memory_order_release);
                if (stop_flag.load(std::memory_order_acquire)) break;
                if (active || policy_pending || tx_notify.exchange(false, std::memory_order_acq_rel)) {
                    routing.poll(std::chrono::milliseconds(0));
                } else {
                    if (!device.has_uring_rx()) events.stop_uring();
                    events.arm(!udp_reply_fragments.blocked());
                    bool no_tcp = tcp4_flows.empty() && tcp6_flows.empty() &&
                                  (!table4 || table4->size() == 0) && (!table6 || table6->size() == 0);
                    bool has_udp_or_policy = !udp4_direct.empty() || !udp6_direct.empty() ||
                        !udp4_proxy.empty() || !udp6_proxy.empty() ||
#ifdef NEXUS_ENABLE_FAKEIP
                        !udp4_aliases.empty() || !udp6_aliases.empty() ||
#endif
                        poll_policy;
                    auto wait_ms = no_tcp ? std::chrono::milliseconds(has_udp_or_policy ? 100 : 500)
                                          : std::chrono::milliseconds(10);
                    struct PollGuard { bool& f; ~PollGuard() { f = false; } } poll_guard{in_blocking_poll_};
                    in_blocking_poll_ = true;
                    routing.poll(wait_ms);
                    in_blocking_poll_ = false;
                    if (events.take_policy_ready()) next_policy_check = {};
                    events.drain_wake();
                }
            }
        } catch (std::bad_alloc const&) { record_failure("TUN out of memory"); }
        catch (std::exception const& ex) { record_failure(std::string("TUN runtime error: ") + ex.what()); }
        catch (...) { record_failure("TUN unexpected error"); }
        stop_flag.store(true, std::memory_order_release);
        active_flows.store(0, std::memory_order_release);
        for (auto& [id, s] : tcp4_flows) { s->closed = true; s->wake(); }
        for (auto& [id, s] : tcp6_flows) { s->closed = true; s->wake(); }
        for (auto* flows : {&udp4_proxy, &udp6_proxy})
            for (auto& [id, slots] : *flows)
                for (auto const& flow : slots) { flow->failed = true; flow->work.set(); flow->cancel_packets(); }
#ifdef NEXUS_ENABLE_FAKEIP
        for (auto* aliases : {&udp4_aliases, &udp6_aliases})
            for (auto& [id, flow] : *aliases) {
                flow->proxy_failed = true; flow->tx_work.set();
                flow->cancel_packets();
                flow->socket.close(); flow->session.close(); flow->pending_event.set();
            }
#endif
        routing.set_traffic_close_wake(nullptr, nullptr);
        if (bridge_handle) bridge_handle->set_wake_callback(nullptr, nullptr);
        events.stop(); routing.stop();
#ifdef NEXUS_ENABLE_FAKEIP
        udp4_aliases.clear(); udp6_aliases.clear();
#endif
        udp_replies.clear(); udp4_direct.clear(); udp6_direct.clear();
        release_device();
    }

    auto TunHost::release_device() noexcept -> void {
        std::lock_guard lock(policy_mutex);
        std::string err; bool had = failed_flag.load(std::memory_order_acquire);
        device.release(err, had);
        if (!err.empty() && !failed_flag.load(std::memory_order_acquire)) record_failure(std::move(err));
    }

    auto TunHost::stop_internal() noexcept -> void {
        stop_flag.store(true, std::memory_order_release);
        routing.set_traffic_close_wake(nullptr, nullptr);
        if (bridge_handle) bridge_handle->set_wake_callback(nullptr, nullptr);
        events.notify_async();
        if (worker.joinable()) worker.join();
        else { events.stop(); routing.stop(); release_device(); }
    }

    auto TunHost::start() -> std::expected<std::string, std::string> {
        auto r = start_impl();
        if (r) { std::lock_guard lock(g_active_tun_mutex); g_active_tun_hosts[&parent] = this; }
        return r;
    }
    auto TunHost::start(packet::PlatformTun dev) -> std::expected<std::string, std::string> {
        auto r = start_impl(std::move(dev));
        if (r) { std::lock_guard lock(g_active_tun_mutex); g_active_tun_hosts[&parent] = this; }
        return r;
    }
    auto TunHost::start(std::shared_ptr<platform::ExternalTunBridge> bridge) -> std::expected<std::string, std::string> {
        auto r = start_bridge_impl(std::move(bridge));
        if (r) { std::lock_guard lock(g_active_tun_mutex); g_active_tun_hosts[&parent] = this; }
        return r;
    }
    auto TunHost::healthy() const noexcept -> bool { return !failed_flag.load(std::memory_order_acquire); }
    // The TUN pump, not the listener template, owns the live routing executor.
    auto TunHost::request_memory_reclaim(std::uint8_t level) noexcept -> void {
        if (!level || stop_flag.load(std::memory_order_acquire)) return;
        pending_control.fetch_or(reclaim_dns, std::memory_order_release);
        routing.request_memory_reclaim(level);
        events.notify_async();
    }
    auto TunHost::request_network_change(std::shared_ptr<platform::network::Snapshot const> const& previous,
        std::shared_ptr<platform::network::Snapshot const> const& current) noexcept -> void {
        if (!current || stop_flag.load(std::memory_order_acquire)) return;
        // The supervisor has already filtered unrelated topology updates.
        pending_control.fetch_or(reset_udp, std::memory_order_release);
        routing.request_network_change(previous, current);
        events.notify_async();
    }
    auto TunHost::queue_outbound_probe(std::shared_ptr<relay::OutboundProbe> probe) -> bool { return routing.queue_outbound_probe(std::move(probe)); }
    auto TunHost::failure() const -> std::optional<std::string> { std::lock_guard lock(failure_mutex); return failure_msg; }
    auto TunHost::update_route_sets(config::TunInbound const& next_tun) -> std::expected<void, std::string> {
        std::lock_guard lock(policy_mutex);
        if (stop_flag.load(std::memory_order_acquire)) return std::unexpected("TUN host is stopping");
        return device.update_route_sets(next_tun);
    }
    auto TunHost::begin_drain() noexcept -> void {
        draining_flag.store(true, std::memory_order_release);
        pending_control.fetch_or(drain_dns, std::memory_order_release);
        events.notify_async();
    }
    auto TunHost::drained() const noexcept -> bool { return !worker.joinable() || active_flows.load(std::memory_order_acquire) == 0; }
    auto TunHost::stop() noexcept -> void {
        { std::lock_guard lock(g_active_tun_mutex); if (auto it = g_active_tun_hosts.find(&parent); it != g_active_tun_hosts.end() && it->second == this) g_active_tun_hosts.erase(it); }
        stop_internal();
    }
    auto update_active_tun_host_route_sets(relay::Server const* server, config::TunInbound const& next_tun) -> std::expected<bool, std::string> {
        std::lock_guard lock(g_active_tun_mutex);
        auto it = g_active_tun_hosts.find(server);
        if (it == g_active_tun_hosts.end() || !it->second) return false;
        auto ok = it->second->update_route_sets(next_tun);
        if (!ok) return std::unexpected(std::move(ok.error()));
        return true;
    }
}
