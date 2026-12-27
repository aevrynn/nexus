// Tailscale DERP relay, MapResponse sink, and TS2021 /machine/set-dns runner helpers.
export module cli.tailscale_relay_runner;
import std;
import capy;
import corosio;
import crypto;
import functional;
import cli.tailscale_bootstrap;
import cli.tailscale_endpoint;
import cli.tailscale_mesh_link;
import cli.tailscale_registry;
import packet.endpoint_tun;
import platform.ip_address;
import platform.socket_options;
import relay;
import tailscale.cert_client;
import tailscale.control;
import tailscale.derp_connection;
import tailscale.derp_selector;
import tailscale.map_session;
import tailscale.wireguard_routes;
import tailscale.wireguard_tun;
import tls.connector;
import tls.profiles;

export namespace cli::tailscale_endpoint::runner_detail {
    namespace io = ::corosio;
    namespace capy = ::capy;
    namespace cc = tailscale::cert_client;
    namespace ds = tailscale::derp_selector;
    namespace noise = tailscale::control;
    using Clock = std::chrono::steady_clock;
    using bootstrap_detail::DynamicResolver;
    using bootstrap_detail::to_corosio_endpoint;
    using Connector = bootstrap_detail::TailscaleConnector;
    using Relay = tailscale::derp::Connection<Connector>;
    using Device = tailscale::wireguard_tun::Device;

    struct PreparedRelay {
        RelayConfig const* config;
        tls::ClientProfile tls;
    };

    inline auto same_dynamic_target(std::optional<ds::DerpTarget> const& a, std::optional<ds::DerpTarget> const& b) noexcept -> bool {
        if (a.has_value() != b.has_value()) return false;
        if (!a) return true;
        return a->region_id == b->region_id && a->node_name == b->node_name && a->host_name == b->host_name &&
               a->port == b->port && a->ipv4 == b->ipv4 && a->ipv6 == b->ipv6 &&
               a->ipv4_disabled == b->ipv4_disabled && a->ipv6_disabled == b->ipv6_disabled &&
               a->tls_server_name == b->tls_server_name && a->tls_cert_sha256 == b->tls_cert_sha256;
    }

    using Dns01WakeBridge = capy::BoundWake<io::io_context>;

    struct RelayState {
        Config const& config;
        Device& device;
        io::io_context& context;
        std::span<PreparedRelay const> relays;
        crypto::X25519Private const& node_identity;
        std::shared_ptr<EndpointServices> services;
        ds::DerpMapSelector selector{ds::SelectorOptions{
            .home_hysteresis_ratio = 0.85,
            .home_hysteresis_min_delta = std::chrono::milliseconds(5),
            .home_min_dwell = std::chrono::seconds(15),
            .rtt_ewma_alpha = 0.35,
        }};
        PreparedRelay const* selected_static = nullptr;
        PreparedRelay const* home_static = nullptr;
        std::vector<PreparedRelay const*> authorized_static{};
        std::optional<ds::DerpTarget> selected_dynamic, home_dynamic;
        Relay* active_relay = nullptr;
        relay::Server* detour_server = nullptr;
        bool& fatal;
        std::uint64_t derp_map_generation = 0, synced_tun_ver = 0; std::uint16_t pinned_exit_derp_region = 0; bool userspace = false;
        capy::async_event tx_wake, sel_wake, stop_wake, probe_wake;
        RelayState(Config const& cfg, Device& dev, io::io_context& ctx, std::span<PreparedRelay const> rel,
                   crypto::X25519Private const& nid, std::shared_ptr<EndpointServices> svc, bool& fat)
            : config(cfg), device(dev), context(ctx), relays(rel), node_identity(nid), services(std::move(svc)), fatal(fat) {}
        auto wake_all() noexcept -> void { sel_wake.set(); stop_wake.set(); tx_wake.set(); probe_wake.set(); }
        auto pick_dynamic_relay() -> std::optional<ds::DerpTarget> {
            if (pinned_exit_derp_region != 0) if (auto p = selector.select_for_region(pinned_exit_derp_region)) return p;
            if (auto p = selector.select_home()) return p;
            return home_dynamic;
        }
    };

    inline auto sync_system_dns_tun_state(RelayState& relay, bool force = false) -> bool {
        if (!relay.services || relay.userspace) return true;
        auto [ver, applied] = relay.device.applied_tun_snapshot();
        if (!force && ver == relay.synced_tun_ver) return true;
        relay.synced_tun_ver = ver;
        auto dev = relay.device.device_name();
        if (!applied || dev.empty()) { relay.services->set_system_tun_state(false, {}, {}, {}); return true; }
        auto plan = packet::build_endpoint_tun_route_plan(*applied);
        if (!plan) { relay.services->set_system_tun_state(false, {}, {}, {}); return false; }
        auto active_ex = relay.device.applied_tun_excludes();
        std::vector<packet::TunCidr> ex;
        if (active_ex) ex = std::move(*active_ex);
        else { ex = std::move(plan->excludes); ex.insert(ex.end(), plan->optional_excludes.begin(), plan->optional_excludes.end()); }
        relay.services->set_system_tun_state(true, std::move(dev), std::move(plan->routes), std::move(ex));
        return true;
    }

    struct MapSink {
        RelayState& relay; std::uint16_t port; UserspaceLink* userspace;
        std::stop_token stop{}; bool (*stop_fn)(void const*) noexcept = nullptr; void const* stop_ctx = nullptr;
        bool ready = false;
        std::uint64_t installed_revision = 0;
        auto is_stopping() const noexcept -> bool { return stop.stop_requested() || (stop_fn && stop_fn(stop_ctx)); }
        auto is_authorized_static(tailscale::map_session::State const& state, PreparedRelay const& entry) const -> bool {
            if (relay.config.relay) return true;
            auto const& policy = *entry.config;
            auto const* map = state.derp_map();
            if (!map) return false;
            auto region = map->regions.find(policy.region);
            if (region == map->regions.end()) return false;
            return std::ranges::any_of(region->second.nodes, [&](auto const& node) {
                if (node.stun_only || node.insecure_for_tests || node.derp_port != policy.port ||
                    node.host_name != policy.server_name ||
                    (!node.cert_name.empty() && node.cert_name != node.host_name)) return false;
                if (!policy.server) return true;
                auto const& text = policy.server->family == 4 ? node.ipv4 : node.ipv6;
                if (text.empty()) return true;
                auto address = platform::parse_ip_address(text);
                return address && address->size == (policy.server->family == 4 ? 4 : 16) && address->bytes == policy.server->address;
            });
        }
        auto select_static(tailscale::map_session::State const& state, std::uint16_t pin = 0) const -> PreparedRelay const* {
            if (relay.config.relay) return &relay.relays.front();
            auto has_region = [&](std::uint16_t region) -> PreparedRelay const* {
                auto it = std::ranges::find_if(relay.authorized_static, [region](auto const* e) { return e->config->region == region; });
                return it == relay.authorized_static.end() ? nullptr : *it;
            };
            if (pin != 0) if (auto p = has_region(pin)) return p;
            if (auto p = has_region(state.self()->home_derp)) return p;
            for (auto const* e : relay.authorized_static)
                if (std::ranges::any_of(state.peers(), [&](auto const& p) { return p.machine_authorized && !p.expired && p.home_derp == e->config->region; })) return e;
            return nullptr;
        }
        auto set_static_relay(PreparedRelay const* next) noexcept -> void {
            if (relay.selected_static == next) return;
            relay.selected_static = next; if (relay.active_relay) relay.active_relay->cancel();
            relay.device.relay_ready(false);
            auto region = relay.selected_static ? relay.selected_static->config->region : std::uint16_t{0};
            relay.device.select_relay(region); if (relay.services) relay.services->set_home_derp(region);
            relay.stop_wake.set(); relay.sel_wake.set();
        }
        auto set_dynamic_relay(std::optional<ds::DerpTarget> next) noexcept -> void {
            if (same_dynamic_target(relay.selected_dynamic, next)) return;
            relay.selected_dynamic = std::move(next); if (relay.active_relay) relay.active_relay->cancel();
            relay.device.relay_ready(false);
            auto region = relay.selected_dynamic ? relay.selected_dynamic->region_id : std::uint16_t{0};
            relay.device.select_relay(region); if (relay.services) relay.services->set_home_derp(region);
            relay.stop_wake.set(); relay.sel_wake.set();
        }
        auto install(tailscale::map_session::State const& state) -> bool {
            if (is_stopping() || !state.self()) return false;
            relay.pinned_exit_derp_region = relay.device.exit_node_relay_region(&state);
            PreparedRelay const* next_static = nullptr; std::optional<ds::DerpTarget> next_dynamic;
            bool map_changed = false; std::uint16_t next_region = 0;
            if (!relay.relays.empty()) {
                relay.authorized_static.clear();
                for (auto const& e : relay.relays) if (is_authorized_static(state, e)) relay.authorized_static.push_back(&e);
                relay.home_static = select_static(state, 0);
                next_static = select_static(state, relay.pinned_exit_derp_region);
                next_region = next_static ? next_static->config->region : std::uint16_t{0};
            } else {
                map_changed = state.sync_derp_selector(relay.selector);
                if (map_changed) ++relay.derp_map_generation;
                relay.home_dynamic = relay.selector.select_home();
                if (!relay.home_dynamic) for (auto const& peer : state.peers()) {
                    if (!peer.machine_authorized || peer.expired || !peer.home_derp || peer.home_derp > 65535) continue;
                    relay.home_dynamic = relay.selector.select_for_region(static_cast<std::uint16_t>(peer.home_derp));
                    if (relay.home_dynamic) break;
                }
                next_dynamic = relay.pick_dynamic_relay();
                next_region = next_dynamic ? next_dynamic->region_id : std::uint16_t{0};
            }
            if (is_stopping()) return false;
            relay.device.select_relay(next_region);
            if (!relay.device.install(state, installed_revision)) {
                if (!is_stopping()) std::cerr << "Tailscale endpoint: could not install authorized WireGuard routes\n";
                return false;
            }
            if (!userspace) {
                if (is_stopping()) return false;
                (void)sync_system_dns_tun_state(relay);
                if (is_stopping() || !relay.device.flush_tun_sync() || !sync_system_dns_tun_state(relay, true)) {
                    if (relay.services) relay.services->set_system_tun_state(false, {}, {}, {});
                    return false;
                }
            }
            if (is_stopping()) return false;
            if (relay.services) relay.services->sync_state(state);
            installed_revision = state.revision();
            if (!relay.relays.empty()) set_static_relay(next_static);
            else { set_dynamic_relay(std::move(next_dynamic)); if (map_changed) { relay.probe_wake.set(); relay.sel_wake.set(); } }
            if (userspace) userspace->synchronize(relay.device);
            if (!ready) { std::cout << "Tailscale endpoint \"" << relay.config.name << "\" ready: device=" << relay.config.interface << " port=" << port << '\n' << std::flush; ready = true; }
            return true;
        }

        auto revoke() noexcept -> void {
            set_static_relay(nullptr); relay.home_static = nullptr; relay.authorized_static.clear();
            relay.home_dynamic.reset(); set_dynamic_relay(std::nullopt);
            relay.selector.clear(); relay.device.revoke(); relay.synced_tun_ver = 0;
            if (relay.services) relay.services->revoke_state();
            if (userspace) userspace->withdraw();
            ready = false;
            installed_revision = 0;
        }
    };

    inline auto sync_exit_node_relay_pin(RelayState& st) noexcept -> void {
        auto need = st.device.exit_node_relay_region();
        if (need == st.pinned_exit_derp_region) return;
        st.pinned_exit_derp_region = need;
        auto switch_region = [&](std::uint16_t region) noexcept {
            if (st.active_relay) st.active_relay->cancel();
            st.device.relay_ready(false); st.device.select_relay(region);
            if (st.services) st.services->set_home_derp(region);
            st.stop_wake.set(); st.sel_wake.set();
        };
        if (!st.relays.empty()) {
            PreparedRelay const* next = st.home_static;
            if (need != 0) if (auto it = std::ranges::find_if(st.authorized_static, [need](auto const* e) { return e->config->region == need; }); it != st.authorized_static.end()) next = *it;
            if (st.selected_static != next) { st.selected_static = next; switch_region(next ? next->config->region : std::uint16_t{0}); }
            return;
        }
        if (auto next = st.pick_dynamic_relay(); !same_dynamic_target(st.selected_dynamic, next)) {
            st.selected_dynamic = std::move(next);
            switch_region(st.selected_dynamic ? st.selected_dynamic->region_id : std::uint16_t{0});
        }
    }

    inline auto run_relay_read(RelayState& st, Relay& conn) -> capy::task<capy::results<>> {
        while (auto packet = co_await conn.receive(Clock::now() + std::chrono::seconds(110))) {
            if (!st.device.deliver_relay(packet->peer, packet->bytes)) { st.fatal = true; break; }
        }
        conn.cancel();
        st.stop_wake.set();
        st.tx_wake.set();
        co_return capy::results<>{};
    }

    template<class StoppingFn>
    auto run_relay_write(RelayState& st, Relay& conn, StoppingFn stopping) -> capy::task<capy::results<>> {
        auto limits = conn.settings();
        if (!limits) co_return capy::results<>{};
        auto burst = static_cast<double>(limits->burst ? limits->burst : limits->bytes_per_second);
        double tokens = burst;
        auto last = Clock::now();
        std::optional<Device::RelayPacket> pending;
        st.device.set_relay_wake([](void* c) noexcept { static_cast<capy::async_event*>(c)->set(); }, &st.tx_wake);
        while (conn.settings() && !stopping()) {
            st.tx_wake.clear();
            if (stopping() || !conn.settings()) break;
            if (pending && !st.device.valid_relay_packet(*pending)) pending.reset();
            if (!pending) pending = st.device.next_relay_packet();
            auto now = Clock::now();
            if (limits->bytes_per_second) {
                tokens = std::min(burst, tokens + std::chrono::duration<double>(now - last).count() * limits->bytes_per_second);
                last = now;
            }
            if (pending) {
                auto size = pending->bytes.size() + 37;
                if (!limits->bytes_per_second || size <= tokens) {
                    if (!co_await conn.send(pending->peer, pending->bytes, now + std::chrono::seconds(5))) break;
                    if (limits->bytes_per_second) tokens -= size;
                    pending.reset();
                    continue;
                }
                if (size > burst) { pending.reset(); continue; }
                auto wait_ns = std::max(std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::duration<double>((size - tokens) / limits->bytes_per_second)), std::chrono::nanoseconds(100000));
                auto [error] = co_await io::timeout(st.stop_wake.wait(), now + wait_ns);
                if (stopping() || !conn.settings() || !error || !capy::is_timeout(error)) break;
                continue;
            }
            auto [error] = co_await st.tx_wake.wait();
            if (error) break;
        }
        st.device.set_relay_wake(nullptr, nullptr);
        conn.cancel();
        st.stop_wake.set();
        co_return capy::results<>{};
    }

    inline auto protect_and_filter_endpoints(RelayState& st, std::vector<io::endpoint>& eps) -> bool {
        for (auto const& ep : eps)
            if (!st.device.add_protected_endpoint(bootstrap_detail::from_corosio_endpoint(ep), true, false)) return false;
        if (!sync_system_dns_tun_state(st)) return false;
        if (!st.userspace && (!st.device.flush_tun_sync() || !sync_system_dns_tun_state(st, true))) {
            if (st.services) st.services->set_system_tun_state(false, {}, {}, {});
            return false;
        }
        if (st.userspace) return !eps.empty();
        auto applied = st.device.applied_tun_config();
        if (!applied) return !eps.empty();
        auto plan = packet::build_endpoint_tun_route_plan(*applied);
        if (!plan) return false;
        auto active_ex = st.device.applied_tun_excludes();
        auto const& ex = active_ex ? *active_ex : plan->excludes;
        std::erase_if(eps, [&](io::endpoint const& ep) {
            auto ue = bootstrap_detail::from_corosio_endpoint(ep);
            packet::TunCidr host{ue.family, ue.address, static_cast<std::uint8_t>(ue.family == 6 ? 128 : 32)};
            return std::ranges::any_of(plan->routes, [&](auto const& r) { return packet::tun_cidr_covers(r, host); }) &&
                   std::ranges::none_of(ex, [&](auto const& e) { return packet::tun_cidr_covers(e, host); });
        });
        return !eps.empty();
    }

    template<class StoppingFn>
    auto run_relay_probe(RelayState& st, bool& finished, StoppingFn stopping) -> capy::task<capy::results<>> {
        if (!st.relays.empty() || (st.config.detour_index && *st.config.detour_index >= 2)) co_return capy::results<>{};
        std::size_t round = 0;
        while (!finished && !st.fatal && !stopping()) {
            st.probe_wake.clear();
            if (auto targets = st.selector.probe_targets(round++); targets.size() >= 2) {
                co_await bootstrap_detail::probe_derp_stun(
                    st.context, st.selector, targets, st.config.bootstrap_server, st.config.bootstrap_dns,
                    finished, Clock::now() + std::chrono::seconds(2),
                    [&st](io::endpoint const& ep) -> bool { std::vector<io::endpoint> one{ep}; return protect_and_filter_endpoints(st, one); });
                if (auto best = st.pick_dynamic_relay(); best && !same_dynamic_target(st.selected_dynamic, best)) {
                    st.selected_dynamic = std::move(best); st.device.select_relay(st.selected_dynamic->region_id);
                    if (st.services) st.services->set_home_derp(st.selected_dynamic->region_id);
                    if (st.active_relay) st.active_relay->cancel();
                    st.stop_wake.set(); st.sel_wake.set();
                }
            }
            auto [ec] = co_await io::timeout(st.probe_wake.wait(), Clock::now() + std::chrono::seconds(60));
            if (stopping() || (ec && finished)) break;
        }
        co_return capy::results<>{};
    }

    template<class StoppingFn>
    auto run_relay_loop(RelayState& st, bool& finished, StoppingFn stopping) -> capy::task<capy::results<>> {
        auto tls_backoff = std::chrono::milliseconds(250);
        std::size_t consecutive_tls_failures = 0; std::uint64_t seen_map_gen = st.derp_map_generation;
        while (!finished && !st.fatal && !stopping()) {
            st.sel_wake.clear();
            if (st.derp_map_generation != seen_map_gen) { seen_map_gen = st.derp_map_generation; consecutive_tls_failures = 0; tls_backoff = std::chrono::milliseconds(250); }
            if (!st.relays.empty()) {
                auto selected = st.selected_static;
                if (!selected) {
                    auto [error] = co_await io::timeout(st.sel_wake.wait(), Clock::now() + std::chrono::milliseconds(250));
                    if (stopping() || (error && finished)) break;
                    continue;
                }
                auto const& opt = *selected->config;
                bool const detoured = st.detour_server && st.config.detour_index && *st.config.detour_index >= 2;
                DynamicResolver rr{&st.context, opt.server ? std::optional(to_corosio_endpoint(*opt.server)) : std::nullopt,
                                   opt.host, opt.port, st.config.bootstrap_server, st.config.bootstrap_dns,
                                   detoured ? functional::copyable_function<bool(std::vector<io::endpoint>&)>{}
                                            : functional::copyable_function<bool(std::vector<io::endpoint>&)>{
                                                  [&st](std::vector<io::endpoint>& eps) -> bool { return protect_and_filter_endpoints(st, eps); }}};
                {
                    std::optional<Relay> conn;
                    if (detoured)
                        conn.emplace(opt.authority, st.node_identity, opt.pin, st.context, selected->tls, std::in_place, *st.detour_server, *st.config.detour_index, std::move(rr));
                    else
                        conn.emplace(opt.authority, st.node_identity, opt.pin, tls::detail::TransportMode::physical, st.context, std::move(rr), selected->tls, st.config.tcp_options);
                    struct Clear { RelayState& s; ~Clear() { s.active_relay = nullptr; s.device.relay_ready(false); } } clear{st};
                    st.active_relay = &*conn;
                    if (co_await conn->start(Clock::now() + std::chrono::seconds(10)) && !finished && !stopping() && st.selected_static == selected) {
                        st.stop_wake.clear(); st.device.relay_ready(true);
                        (void)co_await capy::when_all(run_relay_read(st, *conn), run_relay_write(st, *conn, stopping));
                    }
                    st.device.relay_ready(false);
                }
                auto retry = Clock::now() + std::chrono::seconds(1);
                while (!finished && !st.fatal && selected == st.selected_static && !stopping() && Clock::now() < retry) {
                    st.sel_wake.clear(); (void)co_await io::timeout(st.sel_wake.wait(), retry);
                }
                continue;
            }
            auto target = st.selected_dynamic;
            if (!target) {
                auto [error] = co_await io::timeout(st.sel_wake.wait(), Clock::now() + std::chrono::milliseconds(250));
                if (stopping() || (error && finished)) break;
                continue;
            }
            auto derp_tls = bootstrap_detail::build_derp_tls_profile(*target, st.config.ca_file);
            if (!derp_tls) {
                st.selector.record_failure(target->region_id, target->node_name);
                auto next = st.pick_dynamic_relay();
                bool const changed = next && !same_dynamic_target(next, target);
                st.selected_dynamic = std::move(next); ++consecutive_tls_failures;
                auto const max_immediate = std::max<std::size_t>(1, st.selector.probe_target_count());
                if (!changed || !st.selected_dynamic || consecutive_tls_failures >= max_immediate) {
                    if (st.derp_map_generation != seen_map_gen) { seen_map_gen = st.derp_map_generation; consecutive_tls_failures = 0; tls_backoff = std::chrono::milliseconds(250); continue; }
                    auto [error] = co_await io::timeout(st.sel_wake.wait(), Clock::now() + tls_backoff);
                    if (stopping() || (error && finished)) break;
                    if (!error || st.derp_map_generation != seen_map_gen) { seen_map_gen = st.derp_map_generation; consecutive_tls_failures = 0; tls_backoff = std::chrono::milliseconds(250); }
                    else tls_backoff = std::min(tls_backoff * 2, std::chrono::milliseconds(5000));
                }
                continue;
            }
            consecutive_tls_failures = 0; tls_backoff = std::chrono::milliseconds(250);
            bool const detoured = st.detour_server && st.config.detour_index && *st.config.detour_index >= 2;
            auto rr = bootstrap_detail::make_derp_resolver(st.context, *target, st.config.bootstrap_server, st.config.bootstrap_dns);
            if (!detoured) rr.on_resolved = [&st](std::vector<io::endpoint>& eps) -> bool { return protect_and_filter_endpoints(st, eps); };
            bool relay_started = false;
            {
                std::optional<Relay> conn;
                if (detoured)
                    conn.emplace(target->authority, st.node_identity, std::nullopt, st.context, *derp_tls, std::in_place, *st.detour_server, *st.config.detour_index, std::move(rr));
                else
                    conn.emplace(target->authority, st.node_identity, std::nullopt, tls::detail::TransportMode::physical, st.context, std::move(rr), *derp_tls, st.config.tcp_options);
                struct Clear { RelayState& s; ~Clear() { s.active_relay = nullptr; s.device.relay_ready(false); } } clear{st};
                st.active_relay = &*conn; auto t0 = Clock::now();
                if (co_await conn->start(t0 + std::chrono::seconds(10)) && !finished && !stopping() && same_dynamic_target(st.selected_dynamic, target)) {
                    relay_started = true;
                    auto rtt = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - t0);
                    st.selector.record_probe_rtt(target->region_id, target->node_name, std::max(rtt, std::chrono::microseconds(1)));
                    st.stop_wake.clear(); st.device.relay_ready(true);
                    (void)co_await capy::when_all(run_relay_read(st, *conn), run_relay_write(st, *conn, stopping));
                }
            }
            if (!relay_started && !finished && !stopping()) {
                st.selector.record_failure(target->region_id, target->node_name);
                if (auto next = st.pick_dynamic_relay(); next && !same_dynamic_target(st.selected_dynamic, next)) {
                    st.selected_dynamic = std::move(next); st.device.select_relay(st.selected_dynamic->region_id);
                    if (st.services) st.services->set_home_derp(st.selected_dynamic->region_id);
                    continue;
                }
            }
            st.device.relay_ready(false);
            auto retry = Clock::now() + std::chrono::seconds(1);
            while (!finished && !st.fatal && same_dynamic_target(st.selected_dynamic, target) &&
                   st.derp_map_generation == seen_map_gen && !stopping() && Clock::now() < retry) {
                st.sel_wake.clear();
                if (st.derp_map_generation != seen_map_gen) break;
                (void)co_await io::timeout(st.sel_wake.wait(), retry);
            }
        }
        co_return capy::results<>{};
    }

    template<class Connection, class StoppingFn>
    auto run_cert_dns_loop(Connection& connection, io::io_context& context, std::string_view authority,
                           noise::NodePublic const& node, std::shared_ptr<EndpointServices> const& services,
                           std::shared_ptr<Dns01WakeBridge> const& bridge,
                           bool& finished, bool& fatal, StoppingFn stopping) -> capy::task<capy::results<>> {
        if (!services || !bridge) co_return capy::results<>{};
        bridge->attach(context); services->attach_dns01_wake([bridge]() noexcept { (void)bridge->notify(); });
        struct Detach { std::shared_ptr<EndpointServices> const& svc; std::shared_ptr<Dns01WakeBridge> const& br; ~Detach() { svc->attach_dns01_wake({}); br->close(); } } detach{services, bridge};
        auto& wake = bridge->event();
        while (!finished && !fatal && !stopping()) {
            wake.clear();
            while (auto req = services->pop_set_dns()) {
                auto* ch = connection.channel();
                if (!ch || finished || stopping()) { if (req->done) req->done(std::unexpected(cc::Failure{cc::Error::transport})); break; }
                auto prepared = services->cert_coordinator()->prepare_dns01_request(req->domain, req->txt_value, node);
                if (!prepared) { if (req->done) req->done(std::unexpected(prepared.error())); continue; }
                auto res = co_await cc::post_set_dns(*ch, authority, *prepared, req->deadline);
                if (req->done) req->done(std::move(res));
            }
            if (finished || fatal || stopping()) break;
            auto [ec] = co_await io::timeout(wake.wait(), Clock::now() + std::chrono::milliseconds(500));
            if (stopping() || (ec && finished)) break;
        }
        co_return capy::results<>{};
    }
}
