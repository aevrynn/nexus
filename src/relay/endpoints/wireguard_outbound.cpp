module relay;
import std;
import containers.flat_hash_map;
import proxy.v4;
import config;
import crypto;
import encoding.base64_key;
import rulefile;
import net.udp_socket;
import net.udp_connect;
import platform.ip_address;
import platform.socket_options;
import wireguard;
import wireguard.crypto;
import wireguard.endpoint;
import wireguard.multi_peer_outbound;
import wireguard.port;
import wireguard.port_types;
import wireguard.registry;
import wireguard.routing;
import capy;
import corosio;
import relay.l3_mux;
import :raw_l3_host;
import :wireguard_detour;
import :l3_tunnel;
import :raw_l3_runner;

namespace relay {
    namespace {
        using wg_detail::WireGuardDetour; using wg_detail::WireGuardOuterSocket;
        using wg_detail::to_io_endpoint; using wg_detail::to_udp_endpoint;
        using WgPort = wireguard::UdpPort<32, 64, 2048, 1024, wireguard::PortNoHooks,
            wireguard::PortOuterAllowAll, wireguard::ReservedProfile, WireGuardOuterSocket>;
        auto now_ms() noexcept -> std::uint64_t {
            return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
        }
        auto parse_allowed_prefix(std::string_view text) -> std::optional<wireguard::AllowedPrefix> {
            auto slash = text.find('/'); if (slash == std::string_view::npos) return std::nullopt;
            auto ip = platform::parse_ip_address(text.substr(0, slash));
            unsigned bits = 0; auto ps = text.substr(slash + 1);
            auto [end, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), bits);
            if (!ip || ec != std::errc{} || end != ps.data() + ps.size() || bits > (ip->size == 4 ? 32u : 128u)) return std::nullopt;
            wireguard::AllowedPrefix out{static_cast<std::uint8_t>(ip->size == 4 ? 4 : 6), ip->bytes, static_cast<std::uint8_t>(bits)};
            return wireguard::valid_prefix(out) ? std::optional(out) : std::nullopt;
        }

        struct WgPeerConfig {
            std::string host; std::uint16_t port = 51820; wireguard::Key peer_public{};
            std::optional<wireguard::SecretKey> psk; std::vector<wireguard::AllowedPrefix> allowed_ips;
            wireguard::ReservedProfile reserved{}; std::uint16_t keepalive_s = 0, mtu = 0;
            WgPeerConfig() = default; WgPeerConfig(WgPeerConfig&&) noexcept = default;
            auto operator=(WgPeerConfig&&) noexcept -> WgPeerConfig& = default;
            WgPeerConfig(WgPeerConfig const&) = delete; auto operator=(WgPeerConfig const&) -> WgPeerConfig& = delete;
            ~WgPeerConfig() { if (psk) psk->clear(); }
        };

        struct WgProfile {
            std::optional<std::size_t> bootstrap;
            std::uint32_t timeout_ms = 10000;
            wireguard::SecretKey private_key;
            std::vector<WgPeerConfig> peers;
            L3Endpoint l3{};
            bool on_demand = false;
            std::uint32_t idle_timeout_s = 120;
            TcpSocketOptions options;

            struct PortHolder {
                std::expected<WgPort, wireguard::PortFailure> value;
                PortHolder(std::span<std::uint8_t const> key, wireguard::PortOptions opts, wireguard::ReservedProfile wp)
                    : value(WgPort::create(key, opts, {}, wp)) {}
            };

            struct Host : std::enable_shared_from_this<Host> {
                io::io_context& context;
                WgProfile const& profile;
                platform::SocketBinding binding;
                TunnelFactory const* via;
                std::unique_ptr<WireGuardDetour> detour;
                std::unique_ptr<PortHolder> port_holder;
                WgPort* port = nullptr;
                std::optional<io::udp_socket> direct_udp;
                io::endpoint direct_peer{};
                std::unique_ptr<wireguard::MultiPeerOutbound> multi;
                std::optional<io::udp_socket> multi_udp_v4, multi_udp_v6;
                L3Mux mux;
                endpoints::RawL3Callbacks raw_l3;
                std::vector<std::string> resolved_outer_excludes;
                std::vector<net::UdpEndpoint> resolved_peers;
                bool started = false, connecting = false, stopped = false, loop_active = false;
                std::optional<wireguard::PeerHandle> peer;
                std::stop_source stop_src;
                capy::async_event ready_event, wake_event;

                static auto send_ip(void* ctx, std::span<std::uint8_t const> pkt) -> bool {
                    auto* h = static_cast<Host*>(ctx);
                    if (h->stopped) return false;
                    bool ok = false;
                    if (h->multi) ok = h->multi->enqueue_ip(pkt, Clock::now()).has_value();
                    else if (h->port) ok = h->port->enqueue_ip(pkt, Clock::now()).has_value();
                    if (ok) h->wake_event.set();
                    return ok;
                }

                Host(io::io_context& ctx, WgProfile const& p, platform::SocketBinding selected, TunnelFactory const* lower)
                    : context(ctx), profile(p), binding(std::move(selected)), via(lower), mux(p.l3, &Host::send_ip, this) {}

                static auto is_transient_udp_error(std::error_code ec) noexcept -> bool {
                    return ec == std::errc::resource_unavailable_try_again || ec == std::errc::interrupted ||
                           ec == std::errc::connection_reset || ec == std::errc::connection_refused ||
                           ec == std::errc::message_size || ec == std::errc::network_unreachable ||
                           ec == std::errc::host_unreachable || ec == std::errc::no_buffer_space;
                }
                static auto multi_rx_loop(Host* h, io::udp_socket* sock) -> capy::task<capy::results<>> {
                    if (!sock) co_return capy::results<>{};
                    std::array<std::uint8_t, 4096> buf{};
                    while (!h->stopped && !h->stop_src.stop_requested() && h->multi) {
                        io::endpoint src{};
                        auto [ec, n] = co_await sock->recv_from(capy::mutable_buffer(buf.data(), buf.size()), src);
                        if (h->stopped || h->stop_src.stop_requested() || !h->multi) break;
                        if (ec) { if (is_transient_udp_error(ec)) continue; break; }
                        if (n > 0) { (void)h->multi->receive_udp(std::span(buf).first(n), to_udp_endpoint(src), Clock::now()); h->wake_event.set(); }
                    }
                    h->stop(); co_return capy::results<>{};
                }

                static auto clamp_mux_wake(L3Mux const& mux, Clock::time_point now, std::uint64_t ms, Clock::time_point wake_at) noexcept -> Clock::time_point {
                    if (auto mux_ms = mux.next_tick_ms(ms)) {
                        auto mux_tp = now + std::chrono::milliseconds(*mux_ms > ms ? (*mux_ms - ms) : 1u);
                        if (mux_tp < wake_at) return mux_tp;
                    }
                    return wake_at;
                }

                static auto multi_drive_loop(Host* h) -> capy::task<capy::results<>> {
                    while (!h->stopped && !h->stop_src.stop_requested() && h->multi) {
                        h->wake_event.clear();
                        auto now = Clock::now();
                        auto wall = std::chrono::system_clock::now();
                        bool moved = false;
                        auto out = h->multi->poll_tx(now, wall);
                        if (!out) { h->stop(); break; }
                        for (auto const& dg : *out) {
                            auto& sock = dg.destination.family == 6 ? h->multi_udp_v6 : h->multi_udp_v4;
                            if (sock && sock->is_open()) {
                                (void)co_await sock->send_to(capy::const_buffer(dg.bytes.data(), dg.bytes.size()), to_io_endpoint(dg.destination));
                                moved = true;
                            }
                        }
                        auto ms = now_ms();
                        while (auto pkt = h->multi->take_rx()) {
                            if (h->raw_l3.on_rx_ip) h->raw_l3.on_rx_ip(pkt->ip_packet);
                            else h->mux.on_ip_packet(pkt->ip_packet, ms);
                            moved = true;
                        }
                        h->mux.tick(ms);
                        if (h->stopped || h->stop_src.stop_requested()) break;
                        if (moved || h->wake_event.is_set()) continue;
                        auto base = Clock::now();
                        auto wake_at = clamp_mux_wake(h->mux, base, ms,
                            base + std::chrono::milliseconds(h->multi->stats().waking_peers > 0 ? 50 : 1000));
                        auto [ec] = co_await io::timeout(h->wake_event.wait(), wake_at);
                        if (ec && ec != capy::cond::timeout) break;
                    }
                    h->stop();
                    co_return capy::results<>{};
                }

                static auto poll_loop(Host* h) -> capy::task<capy::results<>> {
                    while (!h->stopped && !h->stop_src.stop_requested() && h->port) {
                        h->wake_event.clear();
                        auto now = Clock::now();
                        auto wall = std::chrono::system_clock::now();
                        auto prog = h->port->poll(now, wall);
                        if (!prog) { h->stop(); break; }
                        bool moved = prog->received > 0 || prog->processed > 0 || prog->sent > 0;
                        auto ms = now_ms();
                        while (auto pkt = h->port->take_packet()) {
                            if (h->raw_l3.on_rx_ip) h->raw_l3.on_rx_ip(pkt->packet());
                            else h->mux.on_ip_packet(pkt->packet(), ms);
                            moved = true;
                        }
                        h->mux.tick(ms);
                        if (h->stopped || h->stop_src.stop_requested()) break;
                        if (moved || h->wake_event.is_set()) continue;
                        auto wake_at = clamp_mux_wake(h->mux, now, ms, prog->next_poll);
                        auto [ec] = wake_at == Clock::time_point::max()
                            ? co_await h->wake_event.wait()
                            : co_await io::timeout(h->wake_event.wait(), wake_at);
                        if (ec && ec != capy::cond::timeout) break;
                    }
                    h->stop();
                    co_return capy::results<>{};
                }

                static auto outer_io(Host* h, bool read) -> capy::task<capy::results<>> {
                    auto& outer = h->port->transport_socket();
                    if (h->detour) {
                        auto& lower = *h->detour;
                        if (read) (void)co_await outer.read_from(lower.socket);
                        else (void)co_await outer.write_to(lower.socket, lower.peer);
                    } else if (h->direct_udp) {
                        if (read) (void)co_await outer.read_from(*h->direct_udp);
                        else (void)co_await outer.write_to(*h->direct_udp, h->direct_peer);
                    }
                    h->stop();
                    co_return capy::results<>{};
                }

                static auto run(std::shared_ptr<Host> h) -> capy::task<> {
                    struct Guard { Host& host; ~Guard() { host.loop_active = false; } } guard{*h};
                    if (h->multi) {
                        (void)co_await capy::when_all(
                            multi_drive_loop(h.get()),
                            multi_rx_loop(h.get(), h->multi_udp_v4 ? &*h->multi_udp_v4 : nullptr),
                            multi_rx_loop(h.get(), h->multi_udp_v6 ? &*h->multi_udp_v6 : nullptr));
                    } else {
                        (void)co_await capy::when_all(poll_loop(h.get()), outer_io(h.get(), true), outer_io(h.get(), false));
                    }
                }

                auto start_multi(Session& s, DnsSlot& dns, Clock::time_point deadline) -> capy::task<bool> {
                    auto created = wireguard::MultiPeerOutbound::create(profile.private_key.view());
                    if (!created) co_return false;
                    multi = std::move(*created);
                    auto now = Clock::now();
                    std::optional<io::endpoint> sample_v4, sample_v6;
                    for (auto const& pc : profile.peers) {
                        auto eps = profile.bootstrap
                            ? co_await resolve_bootstrap_owned(s, context, dns, *profile.bootstrap, pc.host, pc.port, deadline)
                            : co_await resolve_local_owned(s, context, dns, pc.host, pc.port, deadline);
                        if (stopped || s.closed || Clock::now() >= deadline || !eps || eps->empty()) co_return false;
                        auto const& ep = eps->front();
                        if (ep.is_v6()) { if (!sample_v6) sample_v6 = ep; }
                        else { if (!sample_v4) sample_v4 = ep; }
                        wireguard::OutboundPeerSpec spec{};
                        spec.peer_public = pc.peer_public;
                        if (pc.psk) {
                            wireguard::SecretKey copy;
                            std::ranges::copy(pc.psk->view(), copy.writable().begin());
                            spec.psk.emplace(std::move(copy));
                        }
                        spec.endpoint = to_udp_endpoint(ep);
                        resolved_peers.push_back(spec.endpoint);
                        resolved_outer_excludes.push_back(raw_l3_detail::udp_host_cidr(spec.endpoint));
                        spec.allowed_ips = pc.allowed_ips; spec.mtu = pc.mtu ? pc.mtu : profile.l3.mtu;
                        spec.persistent_keepalive = std::chrono::seconds(pc.keepalive_s);
                        spec.reserved = pc.reserved; spec.on_demand = profile.on_demand;
                        spec.idle_timeout = std::chrono::seconds(profile.idle_timeout_s);
                        if (!multi->add_peer(std::move(spec), now)) co_return false;
                    }
                    auto const* bptr = binding.configured() ? &binding : nullptr;
                    if (sample_v4) {
                        multi_udp_v4.emplace(context);
                        if (net::prepare_udp_socket(*multi_udp_v4, *sample_v4, bptr, deadline)) co_return false;
                    }
                    if (sample_v6) {
                        multi_udp_v6.emplace(context);
                        if (net::prepare_udp_socket(*multi_udp_v6, *sample_v6, bptr, deadline)) co_return false;
                    }
                    co_return true;
                }

                auto ensure_started(Session& s, DnsSlot& dns, Clock::time_point deadline) -> capy::task<bool> {
                    if (stopped || s.closed || Clock::now() >= deadline || profile.peers.empty()) co_return false;
                    if (started) co_return true;
                    while (connecting) {
                        ready_event.clear();
                        auto [ec] = co_await io::timeout(ready_event.wait(), deadline);
                        if (ec || stopped || s.closed || Clock::now() >= deadline) co_return false;
                        if (started) co_return true;
                    }
                    if (stopped) co_return false;
                    connecting = true;
                    resolved_peers.clear(); resolved_outer_excludes.clear();
                    struct Fin {
                        Host& h;
                        ~Fin() {
                            if (!h.started && !h.loop_active) {
                                if (h.detour) h.detour->close();
                                if (h.direct_udp) { h.direct_udp->close(); h.direct_udp.reset(); }
                                if (h.multi) h.multi->close();
                                if (h.multi_udp_v4) { h.multi_udp_v4->close(); h.multi_udp_v4.reset(); }
                                if (h.multi_udp_v6) { h.multi_udp_v6->close(); h.multi_udp_v6.reset(); }
                                h.multi.reset();
                                h.port = nullptr; h.port_holder.reset(); h.detour.reset();
                            }
                            h.connecting = false; h.ready_event.set();
                        }
                    } fin{*this};
                    if (!via && (profile.peers.size() > 1 || profile.on_demand)) {
                        if (!co_await start_multi(s, dns, deadline)) co_return false;
                    } else {
                        auto const& pc = profile.peers.front();
                        auto eps = profile.bootstrap
                            ? co_await resolve_bootstrap_owned(s, context, dns, *profile.bootstrap, pc.host, pc.port, deadline)
                            : co_await resolve_local_owned(s, context, dns, pc.host, pc.port, deadline);
                        if (stopped || s.closed || Clock::now() >= deadline || !eps || eps->empty()) co_return false;
                        auto const& ep = eps->front(); auto target = to_udp_endpoint(ep);
                        if (via) {
                            net::UdpEndpoint detour_peer{}; std::vector<net::UdpEndpoint> detour_peers;
                            detour = std::make_unique<WireGuardDetour>(s, context, ep);
                            detour->session.physical_peer = &detour_peer; detour->session.physical_peers = &detour_peers;
                            auto connected = co_await detour->connect(*via, context, deadline);
                            detour->session.physical_peer = nullptr; detour->session.physical_peers = nullptr;
                            if (!connected || stopped || s.closed || Clock::now() >= deadline) co_return false;
                            if (!detour_peers.empty()) for (auto const& dp : detour_peers) { resolved_peers.push_back(dp); resolved_outer_excludes.push_back(raw_l3_detail::udp_host_cidr(dp)); }
                            else { auto sel = detour_peer.port ? detour_peer : target; resolved_peers.push_back(sel); resolved_outer_excludes.push_back(raw_l3_detail::udp_host_cidr(sel)); }
                        } else {
                            resolved_peers.push_back(target);
                            resolved_outer_excludes.push_back(raw_l3_detail::udp_host_cidr(target));
                            direct_peer = ep;
                            direct_udp.emplace(context);
                            if (net::prepare_udp_socket(*direct_udp, ep, binding.configured() ? &binding : nullptr, deadline)) co_return false;
                        }
                        wireguard::PortOptions popts{};
                        popts.business_bytes = 2 * 1024 * 1024;
                        popts.tick = std::chrono::milliseconds(1000);
                        port_holder = std::make_unique<PortHolder>(profile.private_key.view(), popts, pc.reserved);
                        if (!port_holder->value) { port_holder.reset(); co_return false; }
                        port = &*port_holder->value;
                        net::UdpEndpoint local{target.family, {}, binding.udp_bind_port.value_or(0)};
                        auto now = Clock::now();
                        port->transport_socket().attach(target);
                        port->transport_socket().set_poll_wake(&wake_event);
                        auto opened = port->open(local, now);
                        if (!opened || Clock::now() >= deadline) co_return false;
                        wireguard::EndpointConfig ec{};
                        ec.peer_public = pc.peer_public;
                        ec.allowed_ips = pc.allowed_ips;
                        ec.peer = target;
                        ec.mtu = pc.mtu ? pc.mtu : profile.l3.mtu;
                        ec.persistent_keepalive = std::chrono::seconds(pc.keepalive_s);
                        auto ph = pc.psk ? port->add_peer(std::move(ec), pc.psk->view()) : port->add_peer(std::move(ec));
                        if (!ph) { port = nullptr; port_holder.reset(); co_return false; }
                        peer = *ph;
                        for (auto const& prefix : pc.allowed_ips) {
                            if (!port->assign_route(*peer, prefix)) { port = nullptr; port_holder.reset(); co_return false; }
                        }
                        (void)port->request_handshake(*peer, now);
                    }
                    loop_active = true;
                    try {
                        auto keep = shared_from_this();
                        capy::run_async(context.get_executor(), []() noexcept {},
                            [keep](std::exception_ptr) noexcept { keep->stop(); })(run(keep));
                    } catch (...) {
                        loop_active = false;
                        stop();
                        co_return false;
                    }
                    started = !stopped;
                    co_return started;
                }

                auto stop() noexcept -> void {
                    if (stopped) return;
                    stopped = true; stop_src.request_stop(); ready_event.set(); wake_event.set(); mux.reset_flows();
                    if (detour) detour->close(); if (port) port->stop(); if (direct_udp) direct_udp->close();
                    if (multi) multi->close(); if (multi_udp_v4) multi_udp_v4->close(); if (multi_udp_v6) multi_udp_v6->close();
                }
            };

            WorkerEpoch hosts_epoch{};
            std::mutex mutex;
            containers::FlatHashMap<io::io_context*, std::shared_ptr<Host>> hosts;
            std::vector<std::pair<io::io_context*, std::shared_ptr<Host>>> retired;
            containers::FlatHashMap<io::io_context*, std::uint8_t> stopping;

            ~WgProfile() { private_key.clear(); }

            auto get_host(io::io_context& ctx, platform::SocketBinding const& binding, TunnelFactory const* via) -> std::shared_ptr<Host> {
                return l3_detail::get_or_create_l3_host<Host>(*this, ctx, [&] {
                    return std::make_shared<Host>(ctx, *this, binding, via);
                });
            }
        };

        using l3_detail::L3Tunnel;
        using WgTunnel = L3Tunnel<WgProfile::Host>;

        auto load_peer(std::string_view host, std::uint16_t port, std::string_view pub_file,
                       std::optional<std::string_view> psk_file, std::span<std::string const> allowed,
                       bool warp, std::array<std::uint8_t, 3> reserved, std::uint16_t keepalive_s)
            -> std::expected<WgPeerConfig, std::string> {
            if (host.empty() || !port) return std::unexpected("invalid WireGuard peer endpoint");
            WgPeerConfig pc;
            pc.host = host; pc.port = port; pc.keepalive_s = keepalive_s;
            auto wp = wireguard::ReservedProfile::create(warp ? wireguard::Provider::warp : wireguard::Provider::standard, reserved);
            if (!wp) return std::unexpected("invalid WireGuard reserved bytes");
            pc.reserved = *wp;
            {
                auto f = rulefile::read_regular_file(pub_file);
                if (!f) return std::unexpected("WireGuard peer-public-key-file: " + f.error());
                if (!encoding::decode_key(std::span(f->data(), f->size()), pc.peer_public))
                    return std::unexpected("WireGuard peer-public-key-file invalid base64");
            }
            if (psk_file) {
                auto f = rulefile::read_private_file(*psk_file);
                if (!f) return std::unexpected("WireGuard preshared-key-file: " + f.error());
                wireguard::SecretKey psk;
                if (!encoding::decode_key(f->bytes(), psk.writable()))
                    return std::unexpected("WireGuard preshared-key-file invalid base64");
                pc.psk.emplace(std::move(psk));
            }
            if (allowed.empty()) {
                pc.allowed_ips = {{4, {}, 0}, {6, {}, 0}};
            } else {
                for (auto const& cidr : allowed) {
                    auto p = parse_allowed_prefix(cidr);
                    if (!p) return std::unexpected("invalid WireGuard allowed-ips CIDR: " + cidr);
                    pc.allowed_ips.push_back(*p);
                }
            }
            return pc;
        }
        auto build_wg_profile(config::WireGuardEndpoint const& cfg) -> std::expected<std::shared_ptr<WgProfile>, std::string> {
            if (!cfg.connect_timeout_ms || cfg.connect_timeout_ms > 3600000 || cfg.l3.mtu < 68 || cfg.l3.mtu > 1500 ||
                cfg.l3.idle_timeout_s > 86400 || !cfg.tcp_options.valid())
                return std::unexpected("invalid WireGuard endpoint options");
            auto profile = std::make_shared<WgProfile>();
            profile->bootstrap = cfg.bootstrap_index; profile->timeout_ms = cfg.connect_timeout_ms;
            profile->l3 = {cfg.has_v4, cfg.local_v4, cfg.has_v6, cfg.local_v6, cfg.l3.mtu};
            profile->on_demand = cfg.l3.on_demand; profile->idle_timeout_s = cfg.l3.idle_timeout_s ? cfg.l3.idle_timeout_s : 120u;
            profile->options = cfg.tcp_options;
            auto f = rulefile::read_private_file(cfg.private_key_file);
            if (!f) return std::unexpected("WireGuard private-key-file: " + f.error());
            if (!encoding::decode_key(f->bytes(), profile->private_key.writable())) return std::unexpected("WireGuard private-key-file invalid base64");
            auto add_peer_entry = [&](std::string_view host, std::uint16_t port, std::string_view pub, std::optional<std::string_view> psk,
                std::vector<std::string> const& ips, bool warp, std::array<std::uint8_t, 3> reserved, std::uint16_t ka) -> std::expected<void, std::string> {
                auto loaded = load_peer(host, port, pub, psk, ips, warp, reserved, ka);
                if (!loaded) return std::unexpected(loaded.error());
                profile->peers.push_back(std::move(*loaded)); return {};
            };
            if (!cfg.peers.empty()) {
                for (auto const& p : cfg.peers) {
                    if (auto r = add_peer_entry(p.host, p.port, p.peer_public_key_file,
                        p.preshared_key_file ? std::optional<std::string_view>(*p.preshared_key_file) : std::nullopt,
                        p.allowed_ips, p.warp, p.reserved, p.keepalive_s); !r) return std::unexpected(r.error());
                    profile->peers.back().mtu = p.mtu.value_or(cfg.l3.mtu);
                }
            } else if (auto r = add_peer_entry(cfg.host, cfg.port, cfg.peer_public_key_file,
                cfg.preshared_key_file ? std::optional<std::string_view>(*cfg.preshared_key_file) : std::nullopt,
                {}, cfg.warp, cfg.reserved, cfg.keepalive_s); !r) return std::unexpected(r.error());
            return profile;
        }
    }

    auto make_wireguard_factory(config::WireGuardEndpoint const& cfg) -> std::expected<TunnelFactory, std::string> {
        auto built = build_wg_profile(cfg); if (!built) return std::unexpected(built.error());
        auto profile = std::move(*built);
        TunnelFactory factory{
            [profile](Session& s, io::io_context& ctx, bool rl, TcpSocketOptions const* lower) -> pro::proxy<TunnelFacade> {
                auto h = profile->get_host(ctx, lower ? lower->binding : profile->options.binding, nullptr);
                return h ? pro::make_proxy<TunnelFacade, WgTunnel>(s, std::move(h), profile->timeout_ms, rl) : pro::proxy<TunnelFacade>{};
            },
            cfg.connect_timeout_ms, [profile](Session& s, io::io_context& ctx, TunnelFactory const& lower, bool rl) -> pro::proxy<TunnelFacade> {
                if (profile->peers.size() > 1 || profile->on_demand) return pro::proxy<TunnelFacade>{};
                auto h = profile->get_host(ctx, platform::SocketBinding{}, &lower);
                return h ? pro::make_proxy<TunnelFacade, WgTunnel>(s, std::move(h), profile->timeout_ms, rl) : pro::proxy<TunnelFacade>{};
            }, std::nullopt, cfg.tcp_options.configured()};
        l3_detail::attach_l3_factory_lifecycle(factory, profile); return factory;
    }

    namespace endpoints {
        auto make_wireguard_raw_l3(config::WireGuardEndpoint const& cfg, RawL3Callbacks callbacks)
            -> std::expected<RawL3Session, std::string> {
            bool const has_tunnel_detour = (cfg.detour_index && *cfg.detour_index >= 2) ||
                (!cfg.detour_index && cfg.detour && *cfg.detour != "direct");
            if ((cfg.peers.size() > 1 || cfg.l3.on_demand) && has_tunnel_detour)
                return std::unexpected("WireGuard detoured system TUN supports only a single non-on-demand peer");
            auto built = build_wg_profile(cfg);
            if (!built) return std::unexpected(built.error());
            auto seed = [cfg](WgProfile::Host& h) {
                if (!h.raw_l3.on_network_update) return;
                RawIpNetworkSpec spec{.interface_name = cfg.l3.interface_name, .mtu = cfg.l3.mtu, .exclude_routes = cfg.route_excludes};
                for (auto const& e : h.resolved_outer_excludes) if (!e.empty()) spec.exclude_routes.push_back(e);
                if (!cfg.addresses.empty()) spec.addresses = cfg.addresses;
                else {
                    std::string v4, v6; raw_l3_detail::format_l3_addresses(v4, v6, cfg.has_v4, cfg.local_v4, cfg.has_v6, cfg.local_v6);
                    if (!v4.empty()) spec.addresses.push_back(v4); if (!v6.empty()) spec.addresses.push_back(v6);
                }
                auto add_def = [&]() { if (cfg.has_v4) spec.include_routes.emplace_back("0.0.0.0/0"); if (cfg.has_v6) spec.include_routes.emplace_back("::/0"); };
                if (cfg.peers.empty()) add_def();
                else for (auto const& p : cfg.peers) {
                    if (p.allowed_ips.empty()) add_def();
                    else for (auto const& a : p.allowed_ips) spec.include_routes.push_back(a);
                }
                h.raw_l3.on_network_update(spec);
            };
            return RawL3Session(std::make_unique<raw_l3_detail::RawL3Runner<WgProfile, WgProfile::Host, decltype(seed)>>(
                std::move(*built), std::move(callbacks), cfg.tcp_options.binding, cfg.connect_timeout_ms, std::move(seed)));
        }
    }
}
