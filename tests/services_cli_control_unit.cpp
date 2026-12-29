#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

import std;
import cli.control;
import cli.dns_message_runtime;
import cli.dns_transports;
import cli.gen_tools;
import cli.outbounds;
import cli.proxy_control_operations;
import cli.proxy_dns_reload;
import cli.proxy_group_health;
import cli.proxy_http_control;
import cli.proxy_listener;
import cli.proxy_listener_reload;
import cli.proxy_log;
import cli.proxy_mode;
import cli.proxy_selector_state;
import cli.proxy_services;
import cli.proxy_tun_reload;
import cli.route_files;
import cli.udp;
import config;
import control_api;
import control_api.types;
import dns.reverse;
import logging;
import logging.cli;
import platform.network_state;
import quic.ech_config;
import relay;
import rules;

namespace {
    auto require(bool ok, std::string_view msg) -> void {
        if (!ok) { std::cerr << "FAIL: " << msg << '\n'; std::exit(1); }
    }

    auto make_temp_dir(std::string_view tag) -> std::filesystem::path {
        auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        auto dir = std::filesystem::temp_directory_path() / std::format("nexus_w2p0b_{}_{}_{}", tag, ::getpid(), stamp);
        std::filesystem::create_directories(dir);
        std::filesystem::permissions(dir, std::filesystem::perms::owner_all);
        return dir;
    }

    auto test_stale_selector_pruning() -> void {
        auto dir = make_temp_dir("sel_prune");
        struct Clean { std::filesystem::path p; ~Clean() { std::error_code ec; std::filesystem::remove_all(p, ec); } } clean{dir};
        {
            cli::SelectorState st;
            require(st.open(dir.string()).has_value(), "open selector state for seeding");
            require(st.select("keep-grp", "node-b").has_value(), "seed keep-grp");
            require(st.select("deleted-grp", "gone-node").has_value(), "seed deleted-grp");
            require(st.select("pruned-grp", "removed-node").has_value(), "seed pruned-grp");
            require(st.select("auto-grp", "node-a").has_value(), "seed auto-grp");
            require(st.select("final-grp", "block").has_value(), "seed incompatible final-grp");
        }
        auto kdl = std::format(R"kdl(
control socket="{}" selector-state-directory="{}"
inbounds {{ socks5 "in" {{ listen "127.0.0.1:1080"; authentication "none"; }}; }}
outbounds {{
    direct; block
    socks5 "node-a" {{ server "127.0.0.1:1081"; }}
    socks5 "node-b" {{ server "127.0.0.1:1082"; }}
    selector "keep-grp" {{ member "node-a"; member "node-b"; selected "node-a"; }}
    selector "pruned-grp" {{ member "node-a"; member "node-b"; selected "node-a"; }}
    url-test "auto-grp" {{ member "node-a"; member "node-b"; probe-url "http://127.0.0.1:80/204"; }}
    selector "final-grp" {{ member "node-a"; member "block"; selected "node-a"; }}
}}
routing {{ final "final-grp"; }}
)kdl", (dir / "ctrl.sock").string(), dir.string());
        auto cfg = config::parse_kdl(kdl);
        require(cfg.has_value(), cfg ? "" : cfg.error());
        logging::Runtime logs;
        {
            cli::SelectorState state;
            auto ok = cli::run_detail::initialize_selector_state(state, *cfg, &logs);
            require(ok.has_value(), ok ? "" : ok.error());
            auto find_sel = [&](std::string_view name) -> std::string_view {
                auto it = std::ranges::find(cfg->selectors, name, &config::OutboundSelector::name);
                return it == cfg->selectors.end() ? std::string_view{} : std::string_view(it->selected);
            };
            require(find_sel("keep-grp") == "node-b", "valid selector choice preserved");
            require(find_sel("pruned-grp") == "node-a", "removed member falls back to default");
            require(find_sel("final-grp") == "node-a", "incompatible block choice on final pruned safely");
            require(state.choices().size() == 1 && state.choices()[0].group == "keep-grp" && state.choices()[0].member == "node-b",
                "in-memory SelectorState pruned stale entries");
        }
        {
            cli::SelectorState reopened;
            require(reopened.open(dir.string()).has_value(), "reopen pruned selector state");
            require(reopened.choices().size() == 1 && reopened.choices()[0].group == "keep-grp",
                "on-disk selectors.state persisted pruned choices");
        }
    }

    auto test_global_outbound_and_http_display_names() -> void {
        constexpr std::string_view kdl_rule = R"kdl(
inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds {
    direct { display-name "直连"; }
    block
    socks5 "ob_hk1" { display-name "🇭🇰 Hong Kong 01"; server "127.0.0.1:1081"; }
    socks5 "ob_us1" { display-name "🇺🇸 US West 01"; server "127.0.0.1:1082"; }
    selector "grp_us" { display-name "美国分组"; member "ob_us1"; member "ob_hk1"; selected "ob_us1"; }
    selector "proxy" { display-name "节点选择"; member "ob_hk1"; member "ob_us1"; selected "ob_hk1"; }
}
routing {
    rules { - "route-mode" "global" to="grp_us"; - domain "ex.test" to="proxy"; }
    final "direct"
}
)kdl";
        auto cfg1 = config::parse_kdl(kdl_rule);
        require(cfg1.has_value(), cfg1 ? "" : cfg1.error());
        cli::run_detail::RuntimeRouteModeController rm;
        rm.sync(*cfg1);
        auto idx_us1 = config::distributed_outbound_index(*cfg1, "ob_us1");
        auto idx_hk1 = config::distributed_outbound_index(*cfg1, "ob_hk1");
        require(idx_us1 && idx_hk1 && rm.global_outbound_name == "grp_us" && rm.shared->global_outbound.load() == *idx_us1,
            "route-mode global rule binds RuntimeRouteModeController::global_outbound");

        // Scheme switch to global-outbound="proxy" updates non-explicit global_outbound automatically.
        std::string kdl_scheme2(kdl_rule);
        kdl_scheme2.replace(kdl_scheme2.find("to=\"grp_us\""), 11, "to=\"proxy\"");
        auto cfg2 = config::parse_kdl(kdl_scheme2);
        require(cfg2.has_value(), "parse scheme2");
        rm.sync(*cfg2);
        require(rm.global_outbound_name == "proxy" && rm.shared->global_outbound.load() == *idx_hk1,
            "scheme switch updates global_outbound_name to new scheme target");

        // Explicit global-outbound overrides route-mode rule; fallback to "proxy" when final="direct" with no rule.
        constexpr std::string_view kdl_fallback = R"kdl(
inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds { direct; block; socks5 "ob_hk1" { server "127.0.0.1:1081"; }; selector "proxy" { member "ob_hk1"; }; }
routing { final "direct"; })kdl";
        auto cfg_fb = config::parse_kdl(kdl_fallback);
        require(cfg_fb.has_value(), "parse fallback cfg");
        rm.sync(*cfg_fb);
        require(rm.global_outbound_name == "proxy", "final=direct falls back cleanly to proxy when present");

        // HTTP /v1/outbounds, /v1/groups, /v1/connections, /v1/mode, /v1/rules display_name JSON.
        std::vector<cli::run_detail::Listener> listeners;
        std::optional<config::Config> running = *cfg1;
        rm.sync(*running);
        cli::run_detail::ControlOperations ops;
        cli::LocalControl ctrl;
        auto names = route_config::outbound_names(*running);
        control_api::HttpControlServer http;
        auto snap_fn = [&](control_api::SnapshotFields f, std::optional<std::uint64_t> cid) {
            auto s = cli::run_detail::build_control_api_snapshot(listeners, running, 1, names, nullptr, nullptr, ops, ctrl, &rm, f, cid);
            if (control_api::has_field(f, control_api::SnapshotFields::connections)) {
                control_api::ConnectionMetric cm{};
                cm.id = 7; cm.protocol = "socks5"; cm.path = "tunnel"; cm.outbound = "ob_hk1";
                cm.outbound_display_name = std::string(running->outbound_display_name("ob_hk1"));
                s.connections.push_back(std::move(cm));
            }
            return s;
        };
        auto cmd_fn = [](std::span<std::string_view const>) -> std::expected<std::string, std::string> { return std::unexpected("unused"); };
        auto r_ob = http.handle_direct_http_for_test("GET /v1/outbounds HTTP/1.1\r\nHost: x\r\n\r\n", snap_fn, cmd_fn);
        auto r_grp = http.handle_direct_http_for_test("GET /v1/groups HTTP/1.1\r\nHost: x\r\n\r\n", snap_fn, cmd_fn);
        require(r_ob.starts_with("HTTP/1.1 200") && r_ob == r_grp, "GET /v1/groups aliases GET /v1/outbounds identically");
        require(r_grp.contains("\"display_name\":\"节点选择\"") &&
                r_grp.contains("\"selected_display_name\":\"🇭🇰 Hong Kong 01\"") &&
                r_grp.contains("\"display_name\":\"🇭🇰 Hong Kong 01\""), "GET /v1/groups surfaces group & member display_name");
        auto r_conn = http.handle_direct_http_for_test("GET /v1/connections HTTP/1.1\r\nHost: x\r\n\r\n", snap_fn, cmd_fn);
        require(r_conn.starts_with("HTTP/1.1 200") && r_conn.contains("\"outbound\":\"ob_hk1\"") &&
                r_conn.contains("\"outbound_display_name\":\"🇭🇰 Hong Kong 01\""), "GET /v1/connections surfaces outbound_display_name");
        auto r_mode = http.handle_direct_http_for_test("GET /v1/mode HTTP/1.1\r\nHost: x\r\n\r\n", snap_fn, cmd_fn);
        require(r_mode.contains("\"outbound\":\"grp_us\"") && r_mode.contains("\"outbound_display_name\":\"美国分组\""),
            "GET /v1/mode surfaces outbound_display_name");
        auto r_rules = http.handle_direct_http_for_test("GET /v1/rules HTTP/1.1\r\nHost: x\r\n\r\n", snap_fn, cmd_fn);
        require(r_rules.contains("\"target_display_name\":\"节点选择\"") && r_rules.contains("\"target_display_name\":\"直连\""),
            "GET /v1/rules surfaces target_display_name");
        // Omit display_name fields when unset.
        running = *cfg_fb;
        auto names_fb = route_config::outbound_names(*running);
        auto snap_fb = [&](control_api::SnapshotFields f, std::optional<std::uint64_t> cid) {
            return cli::run_detail::build_control_api_snapshot(listeners, running, 1, names_fb, nullptr, nullptr, ops, ctrl, nullptr, f, cid);
        };
        auto r_plain = http.handle_direct_http_for_test("GET /v1/groups HTTP/1.1\r\nHost: x\r\n\r\n", snap_fb, cmd_fn);
        require(!r_plain.contains("display_name"), "unset display_name omitted from JSON");
    }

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
        std::shared_ptr<relay::SnellReplayRegistry> replay;
        auto noop_ss = [](std::span<std::uint8_t const>, std::span<relay::ShadowsocksUserKey const>) {};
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

int main() {
    // 1. Lightweight services KDL parsing (and verify non-wired services stay excluded).
    {
        auto tmp_dir = std::filesystem::temp_directory_path() / std::format("nexus_services_cli_acme_{}_{}",
            std::chrono::steady_clock::now().time_since_epoch().count(), std::random_device{}());
        std::filesystem::create_directories(tmp_dir);
        std::string kdl = std::format(R"kdl(
inbounds {{
    inbound "socks" type="socks5" {{
        listen host="127.0.0.1" port=1080
        authentication "none"
    }}
}}
outbounds {{ outbound "direct" type="direct"; }}
services {{
    memory-watchdog soft-mb=32 hard-mb=48 emergency-mb=64 cooldown-ms=1000
    ssmapi enabled=#true prefix="/ssmapi"
    sni-demux listen-host="127.0.0.1" listen-port=8443 fallback-upstream="127.0.0.1:9443" {{
        rule "*.example.com" upstream="127.0.0.1:443" alpn="h2"
    }}
    acme directory-url="https://acme.invalid/dir" email="ops@example.com" challenge="http-01" state-dir="{}" {{
        domain "edge.example.com"
    }}
    reverse-tunnel token="secret-token" max-streams=64 heartbeat-timeout-ms=15000
    bridge tun-interface="nexus-tun9" physical-interface="eth0" mtu=1500 allow-ipv4=#true allow-ipv6=#false drop-link-local=#true
    tor socks-host="127.0.0.1" socks-port=9050 control-host="127.0.0.1" control-port=9051 isolate-streams=#true
    derp-server max-peers=128
}}
routing {{
    final "direct"
}}
)kdl", tmp_dir.string());

        auto cfg = config::parse_kdl(kdl);
        require(cfg.has_value(), cfg ? "" : cfg.error());
        require(cfg->services.any_configured(), "services configured");
        require(cfg->services.memory_watchdog && cfg->services.memory_watchdog->emergency_mb == 64, "watchdog");
        require(cfg->services.ssmapi && cfg->services.ssmapi->enabled, "ssmapi");
        require(cfg->services.sni_demux && cfg->services.sni_demux->rules.size() == 1 &&
                cfg->services.sni_demux->rules.front().required_alpn == "h2", "sni-demux");
        auto obsolete_rule = kdl;
        obsolete_rule.insert(obsolete_rule.find("alpn=\"h2\""), "role=\"https\" ");
        require(!config::parse_kdl(obsolete_rule), "sni-demux rejects unused role");
        require(cfg->services.acme && cfg->services.acme->domains.size() == 1, "acme");
        require(cfg->services.reverse_tunnel && cfg->services.reverse_tunnel->max_streams == 64, "reverse-tunnel");
        require(cfg->services.bridge && cfg->services.bridge->mtu == 1500, "bridge");
        require(cfg->services.tor && cfg->services.tor->socks_port == 9050, "tor");
        require(cfg->services.derp_server && cfg->services.derp_server->max_peers == 128, "derp-server");

        logging::Runtime logs;
        cli::OptionalServicesRuntime rt;
        config::ServicesConfig live_cfg = cfg->services;
        live_cfg.sni_demux->listen_port = 0;
        live_cfg.bridge.reset();
        auto started = rt.start(live_cfg, logs);
        require(started.has_value() && rt.active_count() == 6, started ? "6 services active" : started.error());
        rt.poll(1000, logs);
        require(std::filesystem::is_empty(tmp_dir), "nxd never creates an ACME account or issuer lock");
        rt.stop();

        // Non-existent bridge physical interface fails closed and rolls back all prior services cleanly.
        config::ServicesConfig fail_cfg = live_cfg;
        fail_cfg.bridge = config::BridgeServiceConfig{.tun_interface = "nx-tun-none", .physical_interface = "nx_nonexistent_if99"};
        auto full = rt.start(fail_cfg, logs);
        require(!full.has_value() && rt.active_count() == 0, "bridge failure rolls back earlier services");
        std::filesystem::remove_all(tmp_dir);

        auto bad_kdl = R"kdl(
inbounds {
    inbound "socks" type="socks5" {
        listen host="127.0.0.1" port=1080
        authentication "none"
    }
}
outbounds { outbound "direct" type="direct"; }
services {
    openvpn
}
routing { final "direct" }
)kdl";
        require(!config::parse_kdl(bad_kdl).has_value(), "excluded service openvpn rejected");
    }

    // 2. HTTP control + ssmapi dispatch round-trip.
    {
        control_api::HttpControlServer srv;
        require(srv.configure_ssmapi(true, "/ssmapi").has_value(), "configure ssmapi");
        auto snap_fn = []() -> control_api::ControlSnapshot { return {}; };
        auto cmd_fn = [](std::span<std::string_view const>) -> std::expected<std::string, std::string> {
            return std::string{"ok"};
        };
        std::string_view body = R"({"username":"alice","uPSK":"secret123","enabled":true,"byteQuota":1024})";
        std::string post_req = std::format(
            "POST /ssmapi/users HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}", body.size(), body);
        auto post_resp = srv.handle_direct_http_for_test(post_req, snap_fn, cmd_fn);
        require(post_resp.contains("201 Created") && post_resp.contains("alice"), "ssmapi POST");

        std::string get_req = "GET /ssmapi/users HTTP/1.1\r\nHost: localhost\r\n\r\n";
        auto get_resp = srv.handle_direct_http_for_test(get_req, snap_fn, cmd_fn);
        require(get_resp.contains("200 OK") && get_resp.contains("alice"), "ssmapi GET");

        std::string stats_req = "GET /ssmapi/stats HTTP/1.1\r\nHost: localhost\r\n\r\n";
        auto stats_resp = srv.handle_direct_http_for_test(stats_req, snap_fn, cmd_fn);
        require(stats_resp.contains("200 OK") && stats_resp.contains("\"userCount\":1"), "ssmapi stats");
    }

    // 3. CLI generate & tools connect verification.
    {
        auto u = cli::generate_uuid();
        require(u && u->size() == 36 && (*u)[14] == '4', "uuid v4");
        auto rk = cli::generate_x25519_keypair(true);
        require(rk && rk->first.size() == 43 && rk->second.size() == 43, "reality keypair");
        auto wg = cli::generate_x25519_keypair(false);
        require(wg && wg->first.size() == 44 && wg->second.size() == 44, "wg keypair");
        auto ss = cli::generate_ss2022_key(32);
        require(ss && ss->size() == 44, "ss2022 key");
        auto cert = cli::generate_self_signed_tls("test.example", 30);
        require(cert && cert->first.contains("BEGIN CERTIFICATE") && cert->second.contains("BEGIN PRIVATE KEY"), "selfsigned tls");
        auto ech = cli::generate_ech_keypair("public.example.com");
        require(ech.has_value(), "ech keypair");
        auto parsed_ech = quic::select_ech_config(ech->config_list_wire);
        require(parsed_ech && parsed_ech->public_name == "public.example.com", "ech config list");

        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        require(fd >= 0, "socket");
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        require(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "bind");
        socklen_t len = sizeof(addr);
        require(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0, "getsockname");
        require(::listen(fd, 4) == 0, "listen");
        auto rtt = cli::probe_tcp_connect("127.0.0.1", ntohs(addr.sin_port), 2000);
        require(rtt && *rtt >= 0.0, "probe_tcp_connect");
        ::close(fd);
    }

    test_stale_selector_pruning();
    test_global_outbound_and_http_display_names();
    test_non_tun_fast_path_and_unified_listener_reload();

    std::cout << "BATCH 168 SERVICES AND CLI TOOLS UNIT TESTS PASSED\n";
    return 0;
}
