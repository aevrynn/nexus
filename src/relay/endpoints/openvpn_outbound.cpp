module relay;
import std;
import containers.flat_hash_map;
import containers.flat_hash_set;
import proxy.v4;
import config;
import crypto;
import platform.linux_random;
import platform.socket_options;
import net.udp_connect;
import net.tcp_connect;
import tls.profiles;
import tls.client_handshake_io;
import tls.application_io;
import openvpn.types;
import openvpn.wire;
import openvpn.control;
import openvpn.session;
import openvpn.tls_crypt;
import capy;
import corosio;
import relay.l3_mux;
import relay.endpoints.vpn_dns_registry;
import :raw_l3_host;
import :l3_tunnel;
import :raw_l3_runner;
import :openvpn_rekey;
import :openvpn_transport;

namespace relay {
    namespace {
        using ovpn_detail::HostState;
        using ovpn_detail::now_ms;

        struct OpenVpnHost : HostState {
            std::atomic<std::size_t>* remote_cursor = nullptr;

            OpenVpnHost(io::io_context& ctx, config::OpenVpnClientEndpoint const& c, tls::ShapedClientProfile const& t,
                        std::string const& pw, std::optional<std::array<std::uint8_t, 256>> const& static_key,
                        std::optional<openvpn::TlsCryptV2ClientKey> const& v2_key,
                        platform::SocketBinding b, TunnelFactory const* d, std::atomic<std::size_t>* cursor,
                        std::uint64_t cfg_gen)
                : HostState(ctx, c, t, pw, static_key, v2_key, std::move(b), d), remote_cursor(cursor) {
                dns_config_gen = cfg_gen;
            }

            static auto run(std::shared_ptr<HostState> h) -> capy::task<> {
                struct Guard {
                    HostState& host;
                    ~Guard() {
                        if (host.udp) host.udp->close();
                        if (host.tcp) host.tcp->close();
                        host.loop_active = false;
                    }
                } guard{*h};
                if (!h->use_tcp) {
                    (void)co_await capy::when_all(udp_rx_loop(h.get()), udp_tx_loop(h.get()), timer_loop(h.get()));
                } else {
                    (void)co_await capy::when_all(tcp_rx_loop(h.get()), tcp_tx_loop(h.get()), timer_loop(h.get()));
                }
            }

            auto reset_attempt_state() noexcept -> void {
                if (detour_tunnel) { detour_tunnel->cancel(); detour_tunnel.reset(); }
                if (detour_session) { detour_session->close(); detour_session.reset(); }
                if (tcp) { tcp->close(); tcp.reset(); }
                if (udp) { udp->close(); udp.reset(); }
                resolved_peers.clear(); resolved_outer_excludes.clear();
                tcp_rx_buf.clear();
                tcp_rx_head = 0;
                ctrl.reset();
                init_control_codec();
            }

            auto connect_remote(Session& s, DnsSlot& dns, config::OpenVpnRemote const& remote,
                                Clock::time_point deadline) -> capy::task<bool> {
                reset_attempt_state();
                if (ctrl_codec_failed || stopped || s.closed || Clock::now() >= deadline) co_return false;
                use_tcp = (via != nullptr) || (remote.transport.value_or(cfg.transport) == config::OpenVpnTransport::tcp);

                auto eps = cfg.bootstrap_index
                    ? co_await resolve_bootstrap_owned(s, context, dns, *cfg.bootstrap_index, remote.host, remote.port, deadline)
                    : co_await resolve_local_owned(s, context, dns, remote.host, remote.port, deadline);
                if (stopped || s.closed || Clock::now() >= deadline || !eps || eps->empty()) co_return false;
                resolved_outer_excludes.clear(); resolved_peers.clear();
                auto record_peer = [&](net::UdpEndpoint const& u) {
                    if (u.port == 0) return;
                    if (!std::ranges::contains(resolved_peers, u)) resolved_peers.push_back(u);
                    if (auto c = raw_l3_detail::udp_host_cidr(u); !c.empty() && !std::ranges::contains(resolved_outer_excludes, c))
                        resolved_outer_excludes.push_back(std::move(c));
                };
                if (!use_tcp) {
                    bool prepared = false;
                    for (auto const& ep : *eps) {
                        if (stopped || s.closed || Clock::now() >= deadline) co_return false;
                        udp.emplace(context);
                        if (!net::prepare_udp_socket(*udp, ep, binding.configured() ? &binding : nullptr, deadline)) {
                            udp_target = ep; resolved_outer_cidr = raw_l3_detail::corosio_host_cidr(ep); record_peer(traffic_endpoint(ep));
                            prepared = true; break;
                        }
                        udp.reset();
                    }
                    if (!prepared) co_return false;
                } else if (via) {
                    bool connected_any = false;
                    for (auto const& ep : *eps) {
                        if (stopped || s.closed || Clock::now() >= deadline) co_return false;
                        net::UdpEndpoint detour_peer{}; std::vector<net::UdpEndpoint> detour_peers;
                        detour_session = std::make_unique<Session>(context);
                        detour_session->dns = s.dns; detour_session->local_dns = s.local_dns; detour_session->route_snapshot = s.route_snapshot;
                        detour_session->tunnel_factories = s.tunnel_factories; detour_session->direct_tcp_options = s.direct_tcp_options;
                        detour_session->physical_peer = &detour_peer; detour_session->physical_peers = &detour_peers;
                        detour_tunnel = (*via)(*detour_session, context, false);
                        auto connected = detour_tunnel ? co_await detour_tunnel->connect_until(ep, deadline) : TunnelConnectResult::failed;
                        detour_session->physical_peer = nullptr; detour_session->physical_peers = nullptr;
                        if (connected == TunnelConnectResult::connected) {
                            resolved_outer_cidr = raw_l3_detail::corosio_host_cidr(ep);
                            for (auto const& dp : detour_peers) record_peer(dp);
                            if (detour_peers.empty() && detour_peer.port != 0) record_peer(detour_peer);
                            if (detour_peer.port != 0) resolved_outer_cidr = raw_l3_detail::udp_host_cidr(detour_peer);
                            connected_any = true; break;
                        }
                        if (detour_tunnel) { detour_tunnel->cancel(); detour_tunnel.reset(); }
                        detour_session.reset();
                    }
                    if (!connected_any) co_return false;
                } else {
                    tcp.emplace(context); bool prep_failed = false;
                    platform::TcpSocketOptions opts = cfg.tcp_options; opts.binding = binding;
                    auto [ec, selected] = co_await net::connect_tcp_candidates(*tcp, std::span(*eps), [](auto const&, auto const&) { return true; }, opts, prep_failed, deadline);
                    if (ec || prep_failed) co_return false;
                    resolved_outer_cidr = raw_l3_detail::corosio_host_cidr(selected); record_peer(traffic_endpoint(selected));
                }

                if (!platform::secure_random(std::as_writable_bytes(std::span(&local_sid, 1))) || local_sid == 0)
                    co_return false;
                ctrl.emplace(local_sid, false);
                auto reset_pkt = tls_crypt_v2.active()
                    ? ctrl->begin_client_reset_v3(now_ms())
                    : ctrl->begin_client_reset(now_ms());
                auto reset_wire = encode_ctrl(reset_pkt);
                if (!reset_wire || !co_await send_wire(*reset_wire)) co_return false;

                std::vector<std::uint8_t> tls_rx;
                while (!ctrl->handshake_started() && Clock::now() < deadline && !stopped) {
                    auto slice_dl = std::min(deadline, Clock::now() + std::chrono::milliseconds(400));
                    auto pkt = co_await recv_wire(slice_dl);
                    if (!pkt) {
                        if (Clock::now() >= deadline) co_return false;
                        if (!co_await send_ctrl_packets(ctrl->retransmit_due(now_ms(), 350))) co_return false;
                        continue;
                    }
                    auto cp = decode_ctrl(*pkt);
                    if (!cp) continue;
                    if (!ctrl->on_packet(*cp, now_ms(), false)) co_return false;
                    if (auto ack = ctrl->take_ack()) {
                        auto aw = encode_ctrl(*ack);
                        if (!aw || !co_await send_wire(*aw)) co_return false;
                    }
                }
                if (!ctrl->handshake_started()) co_return false;

                auto cur_ms = now_ms();
                auto dl_ms = cur_ms + static_cast<std::uint64_t>(std::max<std::int64_t>(
                    1, std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count()));
                auto wall_s = std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count();
                auto hs = tls.handshake(cur_ms, dl_ms, wall_s);
                if (!hs) co_return false;

                static constexpr std::size_t kMaxTlsRxBytes = 65536u;
                while (!hs->complete() && !stopped) {
                    if (!hs->tick(now_ms())) co_return false;
                    if (!hs->pending_output().empty()) {
                        auto const avail = ctrl->available_tx_bytes();
                        if (avail > 0) {
                            auto out = hs->pending_output().first(std::min(hs->pending_output().size(), avail));
                            std::size_t const n = out.size();
                            auto pkts = ctrl->enqueue_tls_bytes(out, now_ms());
                            if (pkts.empty() || !co_await send_ctrl_packets(pkts) || !hs->written(n, now_ms())) co_return false;
                            continue;
                        }
                    }
                    while (!tls_rx.empty() && hs->pending_output().empty() && !hs->complete()) {
                        auto fed = hs->feed(tls_rx, now_ms());
                        if (!fed) co_return false;
                        if (fed->consumed == 0) break;
                        tls_rx.erase(tls_rx.begin(), tls_rx.begin() + static_cast<std::ptrdiff_t>(fed->consumed));
                    }
                    if (hs->complete() || (!hs->pending_output().empty() && ctrl->available_tx_bytes() > 0)) continue;
                    auto slice_dl = std::min(deadline, Clock::now() + std::chrono::milliseconds(400));
                    auto pkt = co_await recv_wire(slice_dl);
                    if (!pkt) {
                        if (Clock::now() >= deadline) co_return false;
                        if (!co_await send_ctrl_packets(ctrl->retransmit_due(now_ms(), 350))) co_return false;
                        continue;
                    }
                    auto cp = decode_ctrl(*pkt);
                    if (!cp) continue;
                    auto chunk = ctrl->on_packet(*cp, now_ms(), false);
                    if (!chunk) co_return false;
                    if (auto ack = ctrl->take_ack()) {
                        auto aw = encode_ctrl(*ack);
                        if (!aw || !co_await send_wire(*aw)) co_return false;
                    }
                    if (chunk->size() > kMaxTlsRxBytes || tls_rx.size() > kMaxTlsRxBytes - chunk->size()) co_return false;
                    tls_rx.insert(tls_rx.end(), chunk->begin(), chunk->end());
                }
                if (!hs->complete()) co_return false;
                auto records = hs->take_application_records();
                if (!records) co_return false;
                tls::ApplicationIo app(std::move(*records));

                openvpn::KeyMethod2Client km_cli;
                std::expected<std::vector<std::uint8_t>, std::string> km_wire = std::unexpected(std::string{});
                std::expected<openvpn::KeyMaterial, std::string> km = std::unexpected(std::string{});
                struct SecretCleanse {
                    openvpn::KeyMethod2Client& cli;
                    std::expected<std::vector<std::uint8_t>, std::string>& wire;
                    std::expected<openvpn::KeyMaterial, std::string>& mat;
                    ~SecretCleanse() {
                        crypto::cleanse(std::span<std::uint8_t>(cli.pre_master));
                        if (!cli.password.empty())
                            crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(cli.password.data()), cli.password.size()));
                        if (wire) crypto::cleanse(std::span<std::uint8_t>(*wire));
                        if (mat) {
                            crypto::cleanse(std::span<std::uint8_t>(mat->tx_key));
                            crypto::cleanse(std::span<std::uint8_t>(mat->rx_key));
                            crypto::cleanse(std::span<std::uint8_t>(mat->tx_iv));
                            crypto::cleanse(std::span<std::uint8_t>(mat->rx_iv));
                        }
                    }
                } cleanse{km_cli, km_wire, km};
                if (!platform::secure_random(std::as_writable_bytes(std::span{km_cli.pre_master})) ||
                    !platform::secure_random(std::as_writable_bytes(std::span{km_cli.random1})) ||
                    !platform::secure_random(std::as_writable_bytes(std::span{km_cli.random2}))) co_return false;
                km_cli.options = openvpn::build_options_string(
                    use_tcp ? openvpn::Transport::tcp : openvpn::Transport::udp, active_cipher,
                    cfg.l3.mtu, false, cfg.tls_auth_mode != config::OpenVpnTlsAuthMode::none);
                km_cli.username = cfg.username;
                km_cli.password = password;
                km_cli.peer_info = openvpn::build_client_peer_info(allowed_ciphers, cfg.l3.mtu, true);
                km_wire = openvpn::encode_key_method2_client(km_cli);
                if (!km_wire || !co_await pump_app_send(app, *ctrl, *km_wire)) co_return false;

                std::vector<std::uint8_t> app_plain;
                std::optional<openvpn::KeyMethod2Server> km_srv;
                while (Clock::now() < deadline && !stopped) {
                    if (app_plain.size() >= 69) {
                        std::size_t km_consumed = 0;
                        if (auto dec = openvpn::decode_key_method2_server(app_plain, &km_consumed)) {
                            km_srv = std::move(*dec);
                            app_plain.erase(app_plain.begin(), app_plain.begin() + static_cast<std::ptrdiff_t>(km_consumed));
                            break;
                        }
                    }
                    if (app_plain.size() > 16384) co_return false;
                    if (!co_await pump_app_recv(app, *ctrl, tls_rx, app_plain, deadline)) co_return false;
                }
                if (!km_srv) co_return false;

                km = openvpn::derive_key_method2_keys(
                    km_cli.pre_master, km_cli.random1, km_srv->random1,
                    km_cli.random2, km_srv->random2, ctrl->local_session_id(), ctrl->remote_session_id(), false);
                if (!km) co_return false;

                constexpr std::array<std::uint8_t, 13> kPushReq{
                    'P', 'U', 'S', 'H', '_', 'R', 'E', 'Q', 'U', 'E', 'S', 'T', '\0'};
                if (!co_await pump_app_send(app, *ctrl, kPushReq)) co_return false;

                auto const pull_filters = ovpn_detail::to_pull_filters(cfg.pull_filters);
                std::optional<openvpn::PushConfig> pushed;
                bool push_complete = false;
                while (!push_complete && Clock::now() < deadline && !stopped) {
                    std::string_view sv(reinterpret_cast<char const*>(app_plain.data()), app_plain.size());
                    if (auto nul = sv.find('\0'); nul != sv.npos) {
                        auto msg = sv.substr(0, nul);
                        auto kind = openvpn::classify_control_message(msg);
                        if (kind == openvpn::ControlMessageKind::auth_failed ||
                            kind == openvpn::ControlMessageKind::halt ||
                            kind == openvpn::ControlMessageKind::restart) co_return false;
                        if (kind == openvpn::ControlMessageKind::push_reply) {
                            auto pr = openvpn::parse_push_reply(msg, pull_filters);
                            if (!pr) co_return false;
                            bool const cont = pr->push_continuation.has_value() && *pr->push_continuation == 2;
                            if (!pushed) pushed = std::move(*pr);
                            else ovpn_detail::merge_push_config(*pushed, *pr);
                            app_plain.erase(app_plain.begin(), app_plain.begin() + static_cast<std::ptrdiff_t>(nul + 1));
                            if (!cont) { push_complete = true; break; }
                            continue;
                        }
                        app_plain.erase(app_plain.begin(), app_plain.begin() + static_cast<std::ptrdiff_t>(nul + 1));
                        continue;
                    }
                    if (app_plain.size() > 16384) co_return false;
                    if (!co_await pump_app_recv(app, *ctrl, tls_rx, app_plain, deadline)) co_return false;
                }
                if (!pushed || !push_complete) co_return false;

                if (cfg.route_no_pull) {
                    pushed->routes_v4.clear(); pushed->routes_v6.clear();
                    pushed->redirect_gateway = false; pushed->redirect_gateway_v6 = false;
                }
                if (pushed->cipher) {
                    if (!cfg.data_ciphers.empty() && !openvpn::validate_pushed_cipher(allowed_ciphers, *pushed->cipher))
                        co_return false;
                    active_cipher = *pushed->cipher;
                }
                L3Endpoint ep_l3{cfg.has_v4, cfg.local_v4, cfg.has_v6, cfg.local_v6, cfg.l3.mtu};
                if (pushed->local_v4) { ep_l3.has_v4 = true; ep_l3.local_v4 = *pushed->local_v4; }
                if (pushed->local_v6) { ep_l3.has_v6 = true; ep_l3.local_v6 = *pushed->local_v6; }
                if (pushed->mtu) ep_l3.mtu = std::clamp<std::uint16_t>(*pushed->mtu, 576, 1500);
                auto const init_ms = now_ms();
                if (pushed->peer_id) {
                    if (!data.init(active_cipher, *km, *pushed->peer_id, 0, init_ms)) co_return false;
                    peer_id = pushed->peer_id;
                } else {
                    if (!data.init_v1(active_cipher, *km, 0, init_ms)) co_return false;
                    peer_id.reset();
                }
                compression = pushed->compression;
                mux.set_endpoint(ep_l3);
                if (raw_l3.on_network_update) {
                    endpoints::RawIpNetworkSpec spec{.interface_name = cfg.l3.interface_name, .mtu = ep_l3.mtu};
                    for (auto const& c : resolved_outer_excludes) spec.exclude_routes.push_back(c);
                    if (!resolved_outer_cidr.empty() && !std::ranges::contains(spec.exclude_routes, resolved_outer_cidr))
                        spec.exclude_routes.push_back(resolved_outer_cidr);
                    if (ep_l3.has_v4) {
                        std::uint8_t v4_pfx = pushed->local_v4 ? std::uint8_t{32} : cfg.local_v4_prefix;
                        if (pushed->topology_subnet && pushed->netmask_v4) {
                            std::uint32_t const m = (std::uint32_t((*pushed->netmask_v4)[0]) << 24) |
                                (std::uint32_t((*pushed->netmask_v4)[1]) << 16) |
                                (std::uint32_t((*pushed->netmask_v4)[2]) << 8) | (*pushed->netmask_v4)[3];
                            std::uint32_t const inv = ~m;
                            if ((inv & (inv + 1u)) == 0u) v4_pfx = static_cast<std::uint8_t>(std::popcount(m));
                        }
                        spec.addresses.push_back(raw_l3_detail::format_ip_cidr(4, ep_l3.local_v4, v4_pfx));
                    }
                    if (ep_l3.has_v6) {
                        auto const v6_pfx = pushed->local_v6 ? (pushed->prefix_v6 ? pushed->prefix_v6 : std::uint8_t{64}) : cfg.local_v6_prefix;
                        spec.addresses.push_back(raw_l3_detail::format_ip_cidr(6, ep_l3.local_v6, v6_pfx));
                    }
                    if (pushed->redirect_gateway) spec.include_routes.emplace_back("0.0.0.0/0");
                    if (pushed->redirect_gateway_v6) spec.include_routes.emplace_back("::/0");
                    for (auto const& r4 : pushed->routes_v4) {
                        std::uint32_t m = (std::uint32_t(r4.netmask[0]) << 24) | (std::uint32_t(r4.netmask[1]) << 16) |
                                          (std::uint32_t(r4.netmask[2]) << 8) | r4.netmask[3];
                        std::uint32_t const inv = ~m;
                        if ((inv & (inv + 1u)) != 0u) continue;
                        spec.include_routes.push_back(raw_l3_detail::format_ip_cidr(4, r4.network, static_cast<std::uint8_t>(std::popcount(m))));
                    }
                    for (auto const& r6 : pushed->routes_v6)
                        spec.include_routes.push_back(raw_l3_detail::format_ip_cidr(6, r6.network, r6.prefix_len));
                    if (!spec.addresses.empty()) raw_l3.on_network_update(spec);
                }
                openvpn::apply_push_keepalive(ping_s, ping_restart_s, *pushed);
                if (exit_notify_count == 0 && pushed->explicit_exit_notify)
                    exit_notify_count = static_cast<std::uint8_t>(std::min<std::uint16_t>(*pushed->explicit_exit_notify, 5u));
                auth_nocache = pushed->auth_nocache;
                if (auto tok = openvpn::resolve_auth_token_credentials(*pushed, cfg.username)) {
                    if (!reneg_password.empty())
                        crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(reneg_password.data()), reneg_password.size()));
                    reneg_username = std::move(tok->first);
                    reneg_password = std::move(tok->second);
                }
                openvpn::RenegotiationPolicy pol{};
                pol.interval_ms = static_cast<std::uint64_t>(cfg.reneg_sec) * 1000ull;
                pol.max_bytes = cfg.reneg_bytes;
                pol.max_packets = cfg.reneg_pkts;
                pol.transition_window_ms = std::max<std::uint64_t>(30000ull,
                    std::min<std::uint64_t>(3600ull * 1000ull, pol.interval_ms > 0 ? pol.interval_ms / 2u : 60000ull));
                data.set_renegotiation_policy(pol);
                active_key_activated_ms = init_ms;

                auto dns_servers = pushed->effective_dns_servers();
                auto dns_domains = pushed->effective_search_domains();
                if (!dns_tag.empty() && (!dns_servers.empty() || !dns_domains.empty())) {
                    bool const is_default = dns_domains.empty();
                    dns_gen = endpoints::publish_vpn_dns(
                        endpoints::VpnDnsKind::openvpn, dns_tag,
                        std::move(dns_servers), std::move(dns_domains), is_default, dns_config_gen, &context);
                }
                co_return true;
            }

            auto ensure_started(Session& s, DnsSlot& dns, Clock::time_point deadline) -> capy::task<bool> {
                if (stopped || s.closed || Clock::now() >= deadline) co_return false;
                if (started) co_return true;
                while (connecting) {
                    ready_event.clear();
                    auto [ec] = co_await io::timeout(ready_event.wait(), deadline);
                    if (ec || stopped || s.closed || Clock::now() >= deadline) co_return false;
                    if (started) co_return true;
                }
                if (stopped) co_return false;
                connecting = true;
                struct Fin {
                    OpenVpnHost& h;
                    ~Fin() { if (!h.started) h.reset_attempt_state(); h.connecting = false; h.ready_event.set(); }
                } fin{*this};

                auto const cur = remote_cursor ? remote_cursor->load(std::memory_order_relaxed) : 0u;
                auto remotes = ovpn_detail::build_remote_candidates(cfg, cur);
                bool connected = false;
                for (std::size_t i = 0; i < remotes.size() && !stopped && !s.closed && Clock::now() < deadline; ++i) {
                    auto const rem = deadline - Clock::now();
                    auto const left = remotes.size() - i;
                    auto slice_dl = deadline;
                    if (left > 1) {
                        auto const min_share = std::min(rem / 2,
                            std::chrono::duration_cast<Clock::duration>(std::chrono::milliseconds(1200)));
                        auto share = std::max(rem / static_cast<std::int64_t>(left), min_share);
                        slice_dl = std::min(deadline, Clock::now() + share);
                    }
                    if (co_await connect_remote(s, dns, remotes[i], slice_dl)) { connected = true; break; }
                    if (remote_cursor) remote_cursor->fetch_add(1, std::memory_order_relaxed);
                }
                if (!connected || stopped) co_return false;

                last_tx_ms = last_rx_ms = now_ms();
                loop_active = true;
                try {
                    auto keep = shared_from_this();
                    capy::run_async(context.get_executor(), []() noexcept {},
                        [keep](std::exception_ptr) noexcept { keep->stop(); })(run(keep));
                } catch (...) { loop_active = false; stop(); co_return false; }
                started = !stopped;
                co_return started;
            }
        };

        struct OpenVpnProfile {
            config::OpenVpnClientEndpoint cfg;
            tls::ShapedClientProfile tls;
            std::string password;
            std::optional<std::array<std::uint8_t, 256>> static_key;
            std::optional<openvpn::TlsCryptV2ClientKey> v2_key;
            std::uint64_t dns_config_gen = 0;
            std::atomic<std::size_t> remote_cursor{0};
            WorkerEpoch hosts_epoch{};
            std::mutex mutex;
            containers::FlatHashMap<io::io_context*, std::shared_ptr<OpenVpnHost>> hosts;
            std::vector<std::pair<io::io_context*, std::shared_ptr<OpenVpnHost>>> retired;
            containers::FlatHashSet<io::io_context*> stopped_contexts;

            OpenVpnProfile(config::OpenVpnClientEndpoint c, ovpn_detail::LoadedClientSecrets sec)
                : cfg(std::move(c)), tls(std::move(sec.tls)), password(std::move(sec.password)),
                  static_key(std::move(sec.static_key)), v2_key(std::move(sec.v2_key)),
                  dns_config_gen(endpoints::current_vpn_dns_config_generation()) {}

            ~OpenVpnProfile() {
                if (!password.empty()) crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(password.data()), password.size()));
                if (static_key) crypto::cleanse(std::span<std::uint8_t>(*static_key));
            }

            auto get_host(io::io_context& ctx, platform::SocketBinding const& binding, TunnelFactory const* via)
                -> std::shared_ptr<OpenVpnHost> {
                return l3_detail::get_or_create_l3_host<OpenVpnHost>(*this, ctx, [&] {
                    return std::make_shared<OpenVpnHost>(ctx, cfg, tls, password, static_key, v2_key, binding, via, &remote_cursor, dns_config_gen);
                });
            }
        };

        using OpenVpnTunnel = l3_detail::L3Tunnel<OpenVpnHost>;
    }

    auto make_openvpn_factory(config::OpenVpnClientEndpoint const& cfg) -> std::expected<TunnelFactory, std::string> {
        auto secrets = ovpn_detail::load_openvpn_client_secrets(cfg);
        if (!secrets) return std::unexpected(secrets.error());
        auto profile = std::make_shared<OpenVpnProfile>(cfg, std::move(*secrets));
        TunnelFactory factory{
            [profile](Session& s, io::io_context& ctx, bool rl, TcpSocketOptions const* lower) -> pro::proxy<TunnelFacade> {
                auto h = profile->get_host(ctx, lower ? lower->binding : profile->cfg.tcp_options.binding, nullptr);
                return h ? pro::make_proxy<TunnelFacade, OpenVpnTunnel>(s, std::move(h), profile->cfg.connect_timeout_ms, rl) : pro::proxy<TunnelFacade>{};
            },
            cfg.connect_timeout_ms,
            [profile](Session& s, io::io_context& ctx, TunnelFactory const& lower, bool rl) -> pro::proxy<TunnelFacade> {
                auto h = profile->get_host(ctx, platform::SocketBinding{}, &lower);
                return h ? pro::make_proxy<TunnelFacade, OpenVpnTunnel>(s, std::move(h), profile->cfg.connect_timeout_ms, rl) : pro::proxy<TunnelFacade>{};
            }, std::nullopt, cfg.tcp_options.configured()
        };
        l3_detail::attach_l3_factory_lifecycle(factory, profile);
        return factory;
    }

    namespace endpoints {
        auto make_openvpn_raw_l3(config::OpenVpnClientEndpoint const& cfg, std::uint64_t config_generation, RawL3Callbacks callbacks)
            -> std::expected<RawL3Session, std::string> {
            if (cfg.l3.on_demand) return std::unexpected("OpenVPN system #true TUN does not support on-demand");
            auto secrets = ovpn_detail::load_openvpn_client_secrets(cfg);
            if (!secrets) return std::unexpected(secrets.error());
            auto profile = std::make_shared<OpenVpnProfile>(cfg, std::move(*secrets));
            profile->dns_config_gen = config_generation;
            auto noop_seed = [](OpenVpnHost&) {};
            return RawL3Session(std::make_unique<raw_l3_detail::RawL3Runner<OpenVpnProfile, OpenVpnHost, decltype(noop_seed)>>(std::move(profile), std::move(callbacks), cfg.tcp_options.binding, cfg.connect_timeout_ms, noop_seed));
        }
    }
}
