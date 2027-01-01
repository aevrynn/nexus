#pragma once

namespace {
    auto test_non_tun_fast_path_and_unified_listener_reload() -> void {
        auto dir = make_temp_dir("nontun_reload");
        struct Clean { std::filesystem::path p; ~Clean() { std::error_code ec; std::filesystem::remove_all(p, ec); } } clean{dir};
        auto cfg_path = dir / "proxy.kdl";
        auto port = static_cast<std::uint16_t>(45000 + (static_cast<std::uint64_t>(::getpid()) % 4000) * 2);
        auto make_cfg = [&](std::string_view label, std::string_view rule_domain, std::string_view extra_ob,
                            std::string_view final_ob, unsigned workers = 1) {
            return std::format(R"kdl(
workers {}
inbounds {{ socks5 "in" {{ listen "127.0.0.1:{}"; authentication "none"; }}; http "in2" {{ listen "127.0.0.1:{}"; authentication "none"; }}; }}
outbounds {{
    direct; block
    socks5 "ob_a" {{ display-name "{}"; server "127.0.0.1:1081"; }}
    {}
    selector "proxy" {{ member "ob_a"; member "direct"; selected "ob_a"; }}
}}
dns {{ servers {{ udp "d1" host="127.0.0.1" port=5353; }}; final "d1"; }}
routing {{
    rules {{ - "route-mode" "global" to="{}"; - domain "{}" to="block"; }}
    final "{}"
}}
)kdl", workers, port, port + 1, label, extra_ob, final_ob, rule_domain, final_ob);
        };
        auto k1 = make_cfg("Node A", "a.test", "", "proxy");
        auto cfg1 = config::parse_kdl(k1);
        require(cfg1.has_value(), cfg1 ? "" : cfg1.error());

        cli::run_detail::ListenerReload reloader;
        cli::run_detail::TunLiveReload tun_reloader;
        reloader.tcp_admission = std::make_shared<relay::TcpAdmission>();
        auto files0 = route_config::load_route_files(*cfg1, cfg_path.string());
        auto dns_prot0 = cli::prepare_dns_transports(*cfg1);
        require(files0 && dns_prot0, "initial files/dns");
        auto shared0 = cli::build_shared_outbounds(*cfg1, *dns_prot0);
        require(shared0 && *shared0 != nullptr, "build_shared_outbounds initial");
        relay::plugin::Resources replay;
        auto noop_ss = [](std::unique_ptr<relay::ListenerKeys>) {};
        auto dns_gen = std::make_unique<relay::SharedDnsGeneration>(2, 2, 0);
        auto route_snapshots = std::make_shared<relay::RouteSnapshots>();
        std::vector<cli::run_detail::Listener> listeners;
        for (std::size_t i = 0; i < cfg1->inbounds.size(); ++i) {
            auto srv = relay::Server::create();
            require(bool(srv), "create initial server");
            require(cli::run_detail::configure_listener(**srv, *cfg1, cfg1->inbounds[i], *dns_prot0, *files0,
                replay, noop_ss, reloader.principals, {}, nullptr, nullptr, *shared0).has_value(), "configure initial listener");
            require((*srv)->bind_shared_dns(*dns_gen, i, i).has_value(), "bind initial shared dns");
            require((*srv)->set_route_snapshots(route_snapshots, i), "set_route_snapshots");
            listeners.push_back(cli::run_detail::make_listener(std::move(*srv), cfg1->inbounds[i]));
        }
        dns_gen->seal();
        for (auto& l : listeners) {
            auto st = l.server->stage_tcp(reloader.tcp_admission, 1, l.port, l.inbound, 1, l.ipv6, l.address);
            require(bool(st), st ? "" : ("stage initial listener: " + st.error().message()));
            l.port = *st;
        }
        require(reloader.tcp_admission->publish(1), "publish initial listeners");
        require(listeners[0].server->shared_outbounds_handle() == *shared0 &&
                listeners[1].server->shared_outbounds_handle() == *shared0, "multi-listener startup shares one outbound factory");
        require(cli::run_detail::publish_group_routes(listeners, *route_snapshots, *cfg1, *files0).has_value(), "initial publish routes");

        std::optional<config::Config> running = *cfg1;
        logging::Runtime logs;
        cli::DnsMessageRuntime dns_messages(logs);
        std::optional<route_config::RouteFiles> group_files = *files0;
        std::optional<cli::run_detail::OutboundGroupHealth> group_health;
        std::shared_ptr<platform::network::Monitor> network;
        auto initial = config::reload_identities(k1);
        require(initial.has_value(), "initial identities");
        reloader.dns_policy_identity = initial->dns_policy;
        tun_reloader.tun_live_identity = initial->tun_live;
        std::string reload_id = initial->full;
        auto secrets_id = *cli::outbound_secrets_fingerprint(*cfg1);
        std::shared_ptr<dns::ReverseCache> rev;
        cli::run_detail::RemoteRulesetManager remote_rs;
        auto udp = std::make_unique<cli::UdpRuntime>();
        cli::SelectorState sel_state;
        cli::run_detail::RuntimeRouteModeController rm;
        rm.sync(*running);
        auto out_names = route_config::outbound_names(*running);
        auto run_dispatch = [&](std::string const& kdl_next) {
            std::ofstream(cfg_path, std::ios::binary | std::ios::trunc) << kdl_next;
            config::ReloadIdentities ids;
            auto parsed = config::parse_kdl(kdl_next, &ids);
            require(parsed.has_value(), parsed ? "" : parsed.error());
            cli::run_detail::ReloadFiles sources(remote_rs, cfg_path.string());
            cli::run_detail::ListenerReloadRuntime rt{listeners, running, dns_gen, dns_messages, route_snapshots,
                group_files, group_health, replay, network, reload_id, logs, rev, sources, rm.shared};
            return cli::run_detail::dispatch_reload_routes(reloader, tun_reloader, rt, kdl_next,
                std::move(*parsed), std::move(ids), secrets_id, *cli::outbound_secrets_fingerprint(*parsed),
                "unavailable", false, true, out_names, rm, sel_state, {}, udp);
        };

        auto k_dn = make_cfg("Node A 🚀", "a.test", "", "proxy");
        require(run_dispatch(k_dn).has_value(), "display-name reload ok");
        require(reloader.listener_generation == 1 && running->outbound_display_name("ob_a") == "Node A 🚀",
            "display-name-only reload updates live map with zero listener rebuild");

        // 2. Non-TUN routing-only reload: 1ms atomic RouteSnapshot swap, ZERO listener rebuild (gen stays 1)!
        auto k_route = make_cfg("Node A 🚀", "b.test", "", "direct");
        std::ofstream(cfg_path, std::ios::binary | std::ios::trunc) << k_route;
        auto pre_route = cli::run_detail::preflight_reload_outcome(logs, cfg_path.string(), false, {}, *running,
            true, false, secrets_id, [](config::Config const& c) { return cli::outbound_secrets_fingerprint(c); },
            reload_id, tun_reloader.tun_live_identity);
        require(pre_route.ok && !pre_route.restart_required, "Non-TUN routing reload preflight has restart_required=false");
        auto snap_gen_before = route_snapshots->load()->front().generation;
        require(run_dispatch(k_route).has_value(), "Non-TUN routing fast-path reload ok");
        require(reloader.listener_generation == 1 && route_snapshots->load()->front().generation > snap_gen_before,
            "Non-TUN routing-only reload swaps RouteSnapshot directly without rebuilding listeners");

        // 3. A non-TUN outbound edit stages a TCP generation swap without restarting.
        auto k_ob = make_cfg("Node A 🚀", "b.test", "socks5 \"ob_b\" { server \"127.0.0.1:1082\"; }", "ob_b");
        std::ofstream(cfg_path, std::ios::binary | std::ios::trunc) << k_ob;
        auto pre_ob = cli::run_detail::preflight_reload_outcome(logs, cfg_path.string(), false, {}, *running,
            true, false, secrets_id, [](config::Config const& c) { return cli::outbound_secrets_fingerprint(c); },
            reload_id, tun_reloader.tun_live_identity);
        require(pre_ob.ok && !pre_ob.restart_required, "Non-TUN outbound edit without providers has restart_required=false");
        auto r_ob = run_dispatch(k_ob);
        require(r_ob.has_value(), r_ob ? "" : r_ob.error());
        require(reloader.listener_generation == 2 && rm.global_outbound_name == "ob_b",
            "Non-TUN outbound edit uses staged TCP generation swap and syncs global_outbound");
        auto shared1 = listeners[0].server->shared_outbounds_handle();
        require(shared1 != nullptr && shared1 != *shared0 && shared1 == listeners[1].server->shared_outbounds_handle(),
            "staged TCP reload shares one newly-built outbound factory across all listeners");

        // 4. Subsequent routing-only reload after outbound edit hits 1ms fast path again (gen stays 2)!
        auto k_route2 = make_cfg("Node A 🚀", "c.test", "socks5 \"ob_b\" { server \"127.0.0.1:1082\"; }", "ob_b");
        require(run_dispatch(k_route2).has_value() && reloader.listener_generation == 2,
            "routing reload after outbound swap still uses 1ms RouteSnapshot fast path");

        // 5. Process option change (workers 1 -> 2) still reports restart_required=true with exact reason ["workers"].
        auto k_workers = make_cfg("Node A 🚀", "c.test", "socks5 \"ob_b\" { server \"127.0.0.1:1082\"; }", "ob_b", 2);
        std::ofstream(cfg_path, std::ios::binary | std::ios::trunc) << k_workers;
        auto pre_w = cli::run_detail::preflight_reload_outcome(logs, cfg_path.string(), false, {}, *running,
            true, false, secrets_id, [](config::Config const& c) { return cli::outbound_secrets_fingerprint(c); },
            reload_id, tun_reloader.tun_live_identity);
        require(!pre_w.ok && pre_w.restart_required && pre_w.restart_reasons == std::vector<std::string>{"workers"},
            "workers change reports exact restart_reasons=[workers]");

        // 6. Routed TUN scheme swap with stable outbounds & http-clients -> preflight restart_required=false.
        auto tun_a = std::string(R"kdl(
inbounds { tun "t0" { interface-name "utun9"; inet4-address "198.18.0.1/24"; }; }
outbounds { direct; block; socks5 "ob_a" { display-name "A"; server "127.0.0.1:1081"; }; selector "proxy" { member "ob_a"; member "direct"; }; }
http-clients { rs-http { outbound "direct"; domain-resolver "d1"; ca-file "/tmp/ca.pem"; }; }
dns { servers { udp "d1" host="127.0.0.1" port=5353; }; rules { - domain "x.test" to="d1"; }; final "d1"; }
routing { rules { - domain "a.test" to="block"; }; final "proxy"; })kdl");
        auto tun_b = std::string(R"kdl(
inbounds { tun "t0" { interface-name "utun9"; inet4-address "198.18.0.1/24"; }; }
outbounds { direct; block; socks5 "ob_a" { display-name "Renamed A"; server "127.0.0.1:1081"; }; selector "proxy" { member "ob_a"; member "direct"; }; }
http-clients { rs-http { outbound "direct"; domain-resolver "d1"; ca-file "/tmp/ca.pem"; }; }
dns { servers { udp "d1" host="127.0.0.1" port=5353; }; rules { - domain "y.test" to="d1"; }; final "d1"; }
routing { rules { - domain "b.test" to="proxy"; }; final "direct"; })kdl");
        config::ReloadIdentities tun_ids;
        auto ctun_a = config::parse_kdl(tun_a, &tun_ids);
        require(ctun_a.has_value(), "parse tun_a");
        std::ofstream(cfg_path, std::ios::binary | std::ios::trunc) << tun_b;
        auto pre_tun = cli::run_detail::preflight_reload_outcome(logs, cfg_path.string(), false, {}, *ctun_a,
            false, true, *cli::outbound_secrets_fingerprint(*ctun_a),
            [](config::Config const& c) { return cli::outbound_secrets_fingerprint(c); }, tun_ids.full, tun_ids.tun_live);
        require(pre_tun.ok && !pre_tun.restart_required, "Routed TUN scheme swap with stable outbounds & http-clients has restart_required=false");

        for (auto& l : listeners) if (l.server) l.server->stop();
        listeners.clear();
        for (auto& g : reloader.retired_tcp) for (auto& l : g->listeners) if (l.server) l.server->stop();
        reloader.retired_tcp.clear();
        dns_gen.reset();
    }
}
