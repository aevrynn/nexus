#include "../include/nexus/core_c_api.h"
import std;
import cli.control;
import cli.dns_message_runtime;
import cli.proxy_control;
import cli.proxy_control_operations;
import cli.proxy_dns_reload;
import cli.proxy_group_health;
import cli.proxy_host;
import cli.proxy_http_control;
import cli.proxy_listener;
import cli.proxy_listener_reload;
import cli.proxy_providers;
import cli.proxy_run_state;
import cli.route_files;
import cli.udp;
import config;
import control_api;
import control_api.types;
import dns.reverse;
import logging;
import logging.cli;
import platform.network_state;
import platform.socket_options;
import relay;
import relay.plugin;
import rules;
import rules.convert_external;
import rules.srs_payload;

namespace {
    int failures = 0;
    auto check(bool ok, std::string_view msg) -> void {
        if (!ok) {
            ++failures;
            std::cerr << "FAIL: " << msg << '\n';
        }
    }

    struct TempDir {
        std::filesystem::path path;
        explicit TempDir(std::string_view prefix) {
            auto stamp = static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
            path = std::filesystem::temp_directory_path() / std::format("{}-{}", prefix, stamp);
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
            std::filesystem::create_directories(path, ec);
        }
        ~TempDir() {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    };

    auto write_text(std::filesystem::path const& p, std::string_view text) -> void {
        std::ofstream out(p, std::ios::binary | std::ios::trunc);
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
    }

    auto test_r5_p2_2_reload_process_options() -> void {
        constexpr std::string_view kdl_base =
            "control socket=\"/tmp/nx-ctrl.sock\" selector-state-directory=\"/tmp/nx-sel-a\"\n"
            "state { directory \"/tmp/nx-state-a\"; }\n"
            "inbounds { socks5 \"in\" { listen \"127.0.0.1:1080\"; authentication \"none\"; }; }\n"
            "outbounds { direct; block; }\n"
            "routing { final \"direct\"; }\n";
        constexpr std::string_view kdl_outbounds =
            "control socket=\"/tmp/nx-ctrl.sock\" selector-state-directory=\"/tmp/nx-sel-a\"\n"
            "state { directory \"/tmp/nx-state-a\"; }\n"
            "inbounds { socks5 \"in\" { listen \"127.0.0.1:1080\"; authentication \"none\"; }; }\n"
            "outbounds { direct; block; socks5 \"extra\" { server \"127.0.0.1:1089\"; }; }\n"
            "routing { final \"extra\"; }\n";
        constexpr std::string_view kdl_sel_dir =
            "control socket=\"/tmp/nx-ctrl.sock\" selector-state-directory=\"/tmp/nx-sel-b\"\n"
            "state { directory \"/tmp/nx-state-a\"; }\n"
            "inbounds { socks5 \"in\" { listen \"127.0.0.1:1080\"; authentication \"none\"; }; }\n"
            "outbounds { direct; block; }\n"
            "routing { final \"direct\"; }\n";
        constexpr std::string_view kdl_state_dir =
            "control socket=\"/tmp/nx-ctrl.sock\" selector-state-directory=\"/tmp/nx-sel-a\"\n"
            "state { directory \"/tmp/nx-state-b\"; }\n"
            "inbounds { socks5 \"in\" { listen \"127.0.0.1:1080\"; authentication \"none\"; }; }\n"
            "outbounds { direct; block; }\n"
            "routing { final \"direct\"; }\n";

        auto c_base = config::parse_kdl(kdl_base);
        auto c_out = config::parse_kdl(kdl_outbounds);
        auto c_sel = config::parse_kdl(kdl_sel_dir);
        auto c_st = config::parse_kdl(kdl_state_dir);
        check(c_base && c_out && c_sel && c_st, "R5 P2-2 configs parse");
        if (c_base && c_out && c_sel && c_st) {
            check(cli::run_detail::reload_process_options_match(*c_base, *c_out),
                "R5 P2-2 outbound-only change matches process options");
            check(!cli::run_detail::reload_process_options_match(*c_base, *c_sel),
                "R5 P2-2 selector-state-directory change requires restart");
            check(!cli::run_detail::reload_process_options_match(*c_base, *c_st),
                "R5 P2-2 state.directory change requires restart");
            auto c_ntp = *c_base; c_ntp.ntp = config::NtpConfig{.host = "127.0.0.1"};
            auto c_svc = *c_base; c_svc.services.memory_watchdog = config::MemoryWatchdogConfig{};
            auto c_net = *c_base; c_net.direct_network = platform::network::Policy{};
            check(!cli::run_detail::reload_process_options_match(*c_base, c_ntp), "R5 P2-2 ntp change requires restart");
            check(!cli::run_detail::reload_process_options_match(*c_base, c_svc), "R5 P2-2 services change requires restart");
            check(!cli::run_detail::reload_process_options_match(*c_base, c_net), "R5 P2-2 direct_network change requires restart");
        }
        std::cout << "  [PASS] R5 P2-2 reload rejects selector-state-directory / state changes\n";
    }

    auto test_r5_p2_3_hot_add_first_selector(TempDir const& tmp) -> void {
        auto port = static_cast<std::uint16_t>(42000 + (static_cast<std::uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count()) % 10000));
        auto kdl1 = std::format(
            "workers 1\n"
            "inbounds {{ socks5 \"in\" {{ listen \"127.0.0.1:{}\"; authentication \"none\"; }}; }}\n"
            "outbounds {{ direct; block; }}\n"
            "routing {{ final \"direct\"; }}\n", port);
        auto kdl2 = std::format(
            "workers 1\n"
            "inbounds {{ socks5 \"in\" {{ listen \"127.0.0.1:{}\"; authentication \"none\"; }}; }}\n"
            "outbounds {{\n  direct; block;\n  socks5 \"node-b\" {{ server \"127.0.0.1:1089\"; }};\n"
            "  selector \"manual\" {{ member \"direct\"; member \"node-b\"; selected \"direct\"; }};\n}}\n"
            "routing {{ final \"manual\"; }}\n", port);

        auto cfg1 = config::parse_kdl(kdl1);
        auto ids1 = config::reload_identities(kdl1);
        config::ReloadIdentities ids2;
        auto cfg2 = config::parse_kdl(kdl2, &ids2);
        check(cfg1 && ids1 && cfg2, "R5 P2-3 parse configs & reload identities");
        if (!cfg1 || !ids1 || !cfg2) return;

        cli::run_detail::ListenerReload reloader;
        reloader.tcp_admission = std::make_shared<relay::TcpAdmission>();
        reloader.dns_policy_identity = ids1->dns_policy;

        auto srv0 = relay::Server::create();
        check(bool(srv0), "R5 P2-3 create initial server");
        if (!srv0) return;
        auto l0 = cli::run_detail::make_listener(std::move(*srv0), cfg1->inbounds.front());
        auto staged0 = l0.server->stage_tcp(reloader.tcp_admission, 1, l0.port, l0.inbound, 1, l0.ipv6, l0.address);
        check(bool(staged0) && reloader.tcp_admission->publish(1), "R5 P2-3 stage & publish initial listener");
        if (staged0) l0.port = *staged0;

        std::vector<cli::run_detail::Listener> listeners;
        listeners.push_back(std::move(l0));
        std::optional<config::Config> running = *cfg1;
        std::unique_ptr<relay::SharedDnsGeneration> dns_gen;
        logging::Runtime logs;
        cli::DnsMessageRuntime dns_messages(logs);
        std::shared_ptr<relay::RouteSnapshots> route_snapshots;
        std::optional<route_config::RouteFiles> group_route_files;
        std::optional<cli::run_detail::OutboundGroupHealth> group_health;
        relay::plugin::Resources resources;
        std::shared_ptr<platform::network::Monitor> network;
        std::string reload_identity = ids1->full;
        std::shared_ptr<dns::ReverseCache> reverse_cache;
        cli::run_detail::RemoteRulesetManager remote_rulesets;
        auto udp = std::make_unique<cli::UdpRuntime>();

        cli::run_detail::ReloadFiles sources(remote_rulesets, (tmp.path / "r5_sel.kdl").string());
        cli::run_detail::ListenerReloadRuntime rt{
            listeners, running, dns_gen, dns_messages, route_snapshots, group_route_files, group_health,
            resources, network, reload_identity, logs, reverse_cache, sources};
        auto applied = reloader.apply(rt, std::move(*cfg2), ids2, false, udp);
        check(bool(applied), applied ? "R5 P2-3 listener reload succeeded" : ("R5 P2-3 reload error: " + applied.error()));
        check(route_snapshots != nullptr && group_route_files.has_value() && running && running->selectors.size() == 1,
            "R5 P2-3 hot-adding first selector initializes route_snapshots & group_route_files");

        if (route_snapshots && group_route_files && running) {
            cli::run_detail::ControlOperations ops;
            cli::LocalControl ctrl;
            auto names = route_config::outbound_names(*running);
            auto pub = [&](config::Config const& cand, std::string_view, std::string_view, bool)
                -> std::expected<bool, std::string> {
                auto ok = cli::run_detail::publish_group_routes(listeners, *route_snapshots, cand, *group_route_files, false);
                if (!ok) return std::unexpected(ok.error());
                return true;
            };
            std::array<std::string_view, 3> cmd{"select", "manual", "node-b"};
            auto res = cli::run_detail::control_request(listeners, running, 1, names, cmd, pub, std::nullopt,
                nullptr, nullptr, cli::ControlRole::administrator, ops, ctrl);
            check(res && running->selectors[0].selected == "node-b",
                res ? "R5 P2-3 select switches newly added selector" : ("R5 P2-3 select error: " + res.error()));
        }

        for (auto& l : listeners) if (l.server) l.server->stop();
        listeners.clear();
        for (auto& g : reloader.retired_tcp) for (auto& l : g->listeners) if (l.server) l.server->stop();
        reloader.retired_tcp.clear();
        dns_gen.reset();
        std::cout << "  [PASS] R5 P2-3 hot-added manual selector on reload is selectable\n";
    }

    std::atomic<int> g_mock_ruleset_fetches{0};
    auto mock_ruleset_fetcher(config::Config const&, config::BlockRules const& spec,
        cli::RulesetValidator const&, bool, std::stop_token, void*) -> std::expected<cli::ManagedRulesetFetchResult, std::string> {
        g_mock_ruleset_fetches.fetch_add(1, std::memory_order_relaxed);
        if (spec.url == "https://mock.test/first.txt") return cli::ManagedRulesetFetchResult{"a.test\n", {"e1", {}}, false};
        if (spec.url == "https://mock.test/second.txt") return cli::ManagedRulesetFetchResult{"b.test\n", {"e2", {}}, false};
        return std::unexpected("mock fetch failed for " + spec.url);
    }

    auto test_r5_p2_4_remote_ruleset_url_change_reload(TempDir const& tmp) -> void {
        g_mock_ruleset_fetches.store(0, std::memory_order_relaxed);
        cli::register_managed_ruleset_fetcher(&mock_ruleset_fetcher);
        struct Guard { ~Guard() { cli::register_managed_ruleset_fetcher(nullptr); } } reset_guard;

        auto make_kdl = [](std::string_view url) {
            return std::format(
                "inbounds {{ socks5 \"in\" {{ listen \"127.0.0.1:1080\"; authentication \"none\"; }}; }}\n"
                "outbounds {{ direct; block; }}\n"
                "http-clients {{ hc {{ outbound \"direct\"; domain-resolver \"sys\"; ca-file \"/tmp/ca.pem\"; }}; }}\n"
                "dns {{\n"
                "  servers {{ udp \"sys\" host=\"127.0.0.1\" port=53; }}\n"
                "  rulesets {{ \"rs\" url=\"{}\" format=\"domain-list\" update-interval-ms=60000 http-client=\"hc\"; }}\n"
                "  rules {{ - rule-set=\"rs\" to=\"sys\"; }}\n"
                "}}\n"
                "routing {{ final \"direct\"; }}\n", url);
        };
        auto k1 = make_kdl("https://mock.test/first.txt");
        auto k_fail = make_kdl("https://mock.test/fail.txt");
        auto k2 = make_kdl("https://mock.test/second.txt");
        auto c1 = config::parse_kdl(k1), cf = config::parse_kdl(k_fail), c2 = config::parse_kdl(k2);
        check(c1 && cf && c2, "R5 P2-4 remote DNS rule-set configs parse");
        if (!c1 || !cf || !c2) return;

        auto cfg_path = (tmp.path / "r5_rs.kdl").string();
        cli::run_detail::RemoteRulesetManager mgr;
        route_config::RuleFileInput in1(cfg_path);
        auto f1 = mgr.fetch_initial(*c1, in1);
        check(bool(f1) && bool(route_config::load_dns_rules(*c1->dns, in1)), "R5 P2-4 initial remote DNS rule-set fetches & loads");

        // Changing URL to an unreachable one fails cleanly without wiping existing cached entry.
        route_config::RuleFileInput inf(cfg_path);
        auto sf = mgr.prepare_reload(*cf, inf);
        check(!sf.has_value() && mgr.has_remote(), "R5 P2-4 failed URL fetch rejects reload & keeps previous remote entry");

        // Changing URL to a new reachable URL fetches the new URL so load_dns_rules succeeds (not ENOENT!).
        route_config::RuleFileInput in2(cfg_path);
        auto s2 = mgr.prepare_reload(*c2, in2);
        check(bool(s2), s2 ? "R5 P2-4 prepare_reload fetches new URL" : ("R5 P2-4 prepare_reload error: " + s2.error()));
        if (s2) {
            auto loaded2 = route_config::load_dns_rules(*c2->dns, in2);
            check(bool(loaded2), loaded2 ? "R5 P2-4 load_dns_rules succeeds on changed URL" : loaded2.error());
            mgr.commit_reload(std::move(*s2));
            route_config::RuleFileInput in_cached(cfg_path);
            mgr.seed_cached(in_cached);
            auto body = in_cached.read("https://mock.test/second.txt");
            check(body && *body == "b.test\n", "R5 P2-4 commit_reload caches new URL body");
        }
        std::cout << "  [PASS] R5 P2-4 hot-reloading changed remote DNS rule-set URL fetches and commits cleanly\n";
    }

#include "support/config_fetch_stop.hpp"
    auto test_r5_p2_5_retired_generation_traffic_preserved() -> void {
        auto active_srv = relay::Server::create();
        auto retired_srv = relay::Server::create();
        check(active_srv && retired_srv && (*active_srv)->enable_traffic_stats(0) && (*retired_srv)->enable_traffic_stats(0),
            "R5 P2-5 create active & retired servers");
        if (!active_srv || !retired_srv) return;

        std::vector<cli::run_detail::Listener> active_listeners;
        active_listeners.push_back({std::move(*active_srv), 1081, relay::Inbound::socks5});
        std::vector<std::unique_ptr<cli::run_detail::RetiredTcpGeneration>> retired_tcp;
        auto gen = std::make_unique<cli::run_detail::RetiredTcpGeneration>();
        gen->listeners.push_back({std::move(*retired_srv), 1080, relay::Inbound::socks5});
        retired_tcp.push_back(std::move(gen));

        std::optional<config::Config> running;
        cli::run_detail::ControlOperations ops;
        cli::LocalControl ctrl;
        std::vector<std::string> names{"direct", "block"};
        auto nop_pub = [](config::Config const&, std::string_view, std::string_view, bool) -> std::expected<bool, std::string> { return true; };
        std::array<std::string_view, 1> cmd_status{"status"};

        {
            auto reg = retired_tcp.front()->listeners.front().server->track_traffic(
                relay::TrafficProtocol::socks5, relay::ConnectPath::direct, std::nullopt, 443, true);
            reg.count(true, 4096, false);
            reg.count(false, 8192, false);
            auto during = cli::run_detail::build_control_api_snapshot(active_listeners, running, 1, names, nullptr, nullptr,
                ops, ctrl, nullptr, control_api::SnapshotFields::listeners, std::nullopt, retired_tcp, {});
            check(during.listeners.size() == 1 && during.listeners[0].upload_bytes == 4096 && during.listeners[0].download_bytes == 8192 &&
                during.listeners[0].direct_upload_bytes == 4096 && during.listeners[0].direct_download_bytes == 8192,
                "R5 P2-5 snapshot includes retired generation bytes while draining");
            auto st = cli::run_detail::control_request(active_listeners, running, 1, names, cmd_status, nop_pub, std::nullopt,
                nullptr, nullptr, cli::ControlRole::administrator, ops, ctrl, nullptr, nullptr, nullptr, true, retired_tcp, {});
            check(st && st->contains("active=1 upload=4096 download=8192 direct-upload=4096 direct-download=8192"),
                "R5 P2-5 UDS status includes draining retired bytes");
        }

        // Reclaim drained retired generation after deadline: bytes MUST be folded into reclaimed accumulators!
        retired_tcp.front()->deadline = std::chrono::steady_clock::now() - std::chrono::seconds(1);
        std::vector<relay::TrafficBytes> rec_bytes;
        bool drained = cli::run_detail::reclaim_retired_generations(retired_tcp, false, rec_bytes, active_listeners.size());
        check(drained && retired_tcp.empty() && rec_bytes.size() == 1 && rec_bytes[0].direct_upload == 4096 && rec_bytes[0].direct_download == 8192,
            "R5 P2-5 reclaim_retired_generations folds drained bytes before erasing generation");

        auto after = cli::run_detail::build_control_api_snapshot(active_listeners, running, 1, names, nullptr, nullptr,
            ops, ctrl, nullptr, control_api::SnapshotFields::listeners, std::nullopt, retired_tcp, rec_bytes);
        check(after.listeners.size() == 1 && after.listeners[0].upload_bytes == 4096 && after.listeners[0].download_bytes == 8192,
            "R5 P2-5 cumulative traffic does not regress to 0 after retired generation eviction");
        auto st_after = cli::run_detail::control_request(active_listeners, running, 1, names, cmd_status, nop_pub, std::nullopt,
            nullptr, nullptr, cli::ControlRole::administrator, ops, ctrl, nullptr, nullptr, nullptr, true, retired_tcp, rec_bytes);
        check(st_after && st_after->contains("active=0 upload=4096 download=8192"), "R5 P2-5 UDS status preserves reclaimed bytes");

        {
            auto reg2 = active_listeners.front().server->track_traffic(
                relay::TrafficProtocol::socks5, relay::ConnectPath::tunnel, std::nullopt, 443, true);
            reg2.count(true, 1024, true);
            reg2.count(false, 2048, true);
            auto combined = cli::run_detail::build_control_api_snapshot(active_listeners, running, 1, names, nullptr, nullptr,
                ops, ctrl, nullptr, control_api::SnapshotFields::listeners, std::nullopt, retired_tcp, rec_bytes);
            check(combined.listeners.size() == 1 && combined.listeners[0].upload_bytes == 5120 && combined.listeners[0].download_bytes == 10240 &&
                combined.listeners[0].direct_upload_bytes == 4096 && combined.listeners[0].proxy_upload_bytes == 1024 &&
                combined.listeners[0].direct_download_bytes == 8192 && combined.listeners[0].proxy_download_bytes == 2048,
                "R5 P2-5 reclaimed bytes add cleanly with active generation direct+proxy bytes");
            auto st_comb = cli::run_detail::control_request(active_listeners, running, 1, names, cmd_status, nop_pub, std::nullopt,
                nullptr, nullptr, cli::ControlRole::administrator, ops, ctrl, nullptr, nullptr, nullptr, true, retired_tcp, rec_bytes);
            check(st_comb && st_comb->contains("active=1 upload=5120 download=10240"), "R5 P2-5 UDS status adds reclaimed + active bytes");
        }
        std::cout << "  [PASS] R5 P2-5 retired generation traffic preserved across generation reclamation\n";
    }

#include "support/ruleset_conversion.hpp"
}

int main() {
    test_large_rule_set();
    test_json_rule_set();
    test_text_rule_sets();
    test_srs_rule_set();

    {
        TempDir tmp("nexus-r5-audit");
        test_r5_p2_2_reload_process_options();
        test_r5_p2_3_hot_add_first_selector(tmp);
        test_r5_p2_4_remote_ruleset_url_change_reload(tmp);
        test_config_fetch_stop(tmp);
        test_r5_p2_5_retired_generation_traffic_preserved();
    }

    if (!failures) std::cout << "Batch 163 rule-set scale & conversion + R5 audit tests passed\n";
    return failures ? 1 : 0;
}
