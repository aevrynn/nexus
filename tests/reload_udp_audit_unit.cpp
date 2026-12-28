// Focused regression tests for Codex Pass F3 findings F3-M5, F3-M6, and F3-M7:
// - F3-M5: Exception-safe TUN route-set rollback (in-flight throwing inbound rolled back + single outer rollback)
// - F3-M6: Atomic RuntimeRouteMode prepare/commit & per-generation publication on live and staged TCP reload
// - F3-M7: Borrowed UDP shutdown scheduler exception retry & safe listener retention without std::terminate
#if !defined(_WIN32)
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

import std;
import capy;
import corosio;
import cli.control;
import cli.dns_endpoint_transports;
import cli.dns_message_runtime;
import cli.dns_transports;
import cli.outbounds;
import cli.proxy_control_operations;
import cli.proxy_dns_reload;
import cli.proxy_group_health;
import cli.proxy_listener;
import cli.proxy_listener_reload;
import cli.proxy_mode;
import cli.proxy_run_state;
import cli.proxy_selector_state;
import cli.proxy_tun_reload;
import cli.vpn_dns_bridge;
import cli.route_files;
import cli.tun_udp;
import cli.udp_enabled;
import config;
import dns.reverse;
import functional;
import logging;
import net.udp_socket;
import logging.cli;
import net.datagram_frame;
import net.stream_datagrams;
import packet.tun_default_policy;
import platform.netlink_socket;
import platform.network_state;
import relay;
import relay.endpoints.vpn_dns_registry;
import rules;
import ss_udp.inbounds;
#include "reload_audit_ext_tests.hpp"

namespace {
    int g_failures = 0;
    auto check(bool ok, std::string_view msg) -> void {
        if (!ok) { ++g_failures; std::cerr << "FAIL [f3-reload-udp]: " << msg << '\n'; }
    }

    struct TempDir {
        std::filesystem::path path;
        explicit TempDir(std::string_view stem) {
            auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
            path = std::filesystem::temp_directory_path() / std::format("{}-{}", stem, stamp);
            std::filesystem::remove_all(path);
            std::filesystem::create_directories(path);
        }
        ~TempDir() { std::error_code ec; std::filesystem::remove_all(path, ec); }
    };

    auto write_file(std::filesystem::path const& p, std::string_view data) -> void {
        std::ofstream f(p, std::ios::binary | std::ios::trunc);
        f.write(data.data(), static_cast<std::streamsize>(data.size()));
    }

    auto alloc_loopback_port(int type) -> std::uint16_t {
        int fd = ::socket(AF_INET, type, 0);
        if (fd < 0) return 0;
        sockaddr_in sa{.sin_family = AF_INET, .sin_port = 0, .sin_addr = {htonl(INADDR_LOOPBACK)}};
        socklen_t len = sizeof(sa);
        std::uint16_t port = 0;
        if (::bind(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0 &&
            ::getsockname(fd, reinterpret_cast<sockaddr*>(&sa), &len) == 0)
            port = ntohs(sa.sin_port);
        ::close(fd);
        return port;
    }

    // F3-M5: TunLiveReload rolls back the throwing in-flight inbound AND earlier inbounds exactly once.
    auto test_f3_m5_tun_throw_rollback(TempDir const& tmp) -> void {
        // Verify TunDefaultPolicy compiles cleanly with custom netlink hooks.
        struct DummyHooks : platform::netlink::NoHooks {};
        packet::TunDefaultPolicy<DummyHooks> policy_check;
        auto idle_stop = policy_check.stop(std::chrono::steady_clock::now() + std::chrono::seconds(1));
        check(!idle_stop.uncertain && policy_check.drained(), "F3-M5: idle TunDefaultPolicy<Hooks> stops drained");

        auto inc = tmp.path / "inc.kdl", cfg_p = tmp.path / "tun.kdl";
        write_file(inc, "rule type=\"ip-cidr\" value=\"10.10.0.0/16\"\n");
        auto kdl = std::format(R"kdl(
inbounds {{
    tun "tun0" {{ interface-name "utun20"; inet4-address "198.18.20.1/24"; auto-route #true; route-address-set "inc"; }}
    tun "tun1" {{ interface-name "utun21"; inet4-address "198.18.21.1/24"; auto-route #true; route-address-set "inc"; }}
}}
outbounds {{ direct; block; }}
routing {{
    rulesets {{ "inc" path="{}" format="kdl"; }}
    rules udp=#true {{ - final "direct"; }}
}})kdl", inc.string());
        write_file(cfg_p, kdl);
        auto cfg = config::parse_kdl(kdl);
        check(bool(cfg), "F3-M5 parse multi-TUN config");
        if (!cfg) return;

        std::vector<cli::run_detail::Listener> listeners;
        for (int i = 0; i < 2; ++i) {
            auto s = relay::Server::create();
            check(bool(s), "F3-M5 create server");
            listeners.push_back({std::move(*s), 0, relay::Inbound::socks5});
        }
        relay::RouteSnapshots snapshots;
        route_config::RuleFileInput ri1(cfg_p.string());
        auto files1 = route_config::load_route_files(*cfg, ri1);
        check(bool(files1), "F3-M5 load gen 1 files");
        cli::run_detail::TunLiveReload tun_reload;
        check(tun_reload.record_initial_route_sets(*cfg, *files1).has_value(), "F3-M5 record initial");
        check(cli::run_detail::publish_group_routes(listeners, snapshots, *cfg, *files1).has_value(), "F3-M5 publish gen 1");

        write_file(inc, "rule type=\"ip-cidr\" value=\"10.10.0.0/16\"\nrule type=\"ip-cidr\" value=\"172.24.0.0/16\"\n");
        route_config::RuleFileInput ri2(cfg_p.string());
        auto files2 = route_config::load_route_files(*cfg, ri2);
        check(bool(files2), "F3-M5 load gen 2 files");

        // 1. Throwing AFTER partially mutating tun1 must roll back BOTH tun1 and tun0 in reverse order, then rethrow.
        std::array<std::vector<std::string>, 2> kernel_inc{
            std::vector<std::string>{"10.10.0.0/16"}, std::vector<std::string>{"10.10.0.0/16"}};
        std::vector<std::string> trace;
        bool threw = false;
        try {
            (void)tun_reload.publish_same_config_routes_with(listeners, snapshots, *cfg, *files2, false, nullptr,
                [&](std::size_t idx, config::TunInbound const& tun) -> std::expected<bool, std::string> {
                    bool const is_rollback = (tun.route_includes.size() == 1);
                    trace.push_back(std::format("{}-{}", is_rollback ? "rb" : "ap", idx));
                    kernel_inc[idx] = tun.route_includes;
                    if (idx == 1 && !is_rollback) throw std::runtime_error("alloc-boom-after-kernel-mutate");
                    return true;
                });
        } catch (std::runtime_error const& e) {
            threw = std::string_view(e.what()) == "alloc-boom-after-kernel-mutate";
        }
        check(threw, "F3-M5: exception from apply_fn propagates cleanly");
        check(trace == std::vector<std::string>{"ap-0", "ap-1", "rb-1", "rb-0"},
            "F3-M5: throwing inbound tun1 AND earlier tun0 both rolled back in reverse order once");
        check(kernel_inc[0] == std::vector<std::string>{"10.10.0.0/16"} &&
              kernel_inc[1] == std::vector<std::string>{"10.10.0.0/16"},
            "F3-M5: kernel routes restored on both tun0 and tun1 after throw");
        check(snapshots.load()->front().generation == 1 &&
              tun_reload.applied_route_sets[0].includes == std::vector<std::string>{"10.10.0.0/16"} &&
              tun_reload.applied_route_sets[1].includes == std::vector<std::string>{"10.10.0.0/16"},
            "F3-M5: snapshot & applied_route_sets untouched after throw rollback");

        // 2. Clean unexpected error on tun1 rolls back ONLY tun0 once (never double-rolls back).
        trace.clear();
        auto clean_err = tun_reload.publish_same_config_routes_with(listeners, snapshots, *cfg, *files2, false, nullptr,
            [&](std::size_t idx, config::TunInbound const& tun) -> std::expected<bool, std::string> {
                bool const is_rollback = (tun.route_includes.size() == 1);
                trace.push_back(std::format("{}-{}", is_rollback ? "rb" : "ap", idx));
                if (idx == 0) { kernel_inc[0] = tun.route_includes; return true; }
                return std::unexpected("clean-netlink-err");
            });
        check(!clean_err.has_value() && trace == std::vector<std::string>{"ap-0", "ap-1", "rb-0"} &&
              kernel_inc[0] == std::vector<std::string>{"10.10.0.0/16"},
            "F3-M5: clean unexpected on tun1 rolls back tun0 strictly once");
        // 3. P4A-M15: Failed rollback marks tun0 unknown so retrying gen-2 never skips kernel reconciliation.
        trace.clear();
        auto rb_fail = tun_reload.publish_same_config_routes_with(listeners, snapshots, *cfg, *files2, false, nullptr,
            [&](std::size_t idx, config::TunInbound const& tun) -> std::expected<bool, std::string> {
                bool const is_rb = (tun.route_includes.size() == 1);
                trace.push_back(std::format("{}-{}", is_rb ? "rb" : "ap", idx));
                if (idx == 0 && !is_rb) { kernel_inc[0] = tun.route_includes; return true; }
                return std::unexpected(is_rb ? "rb-netlink-fail" : "ap1-netlink-fail");
            });
        check(!rb_fail.has_value() && tun_reload.applied_route_sets[0].unknown && tun_reload.applied_route_sets[1].unknown &&
              snapshots.load()->front().generation == 1, "P4A-M15: failed rollback marks applied_route_sets unknown");
        trace.clear();
        auto retry_still_bad = tun_reload.publish_same_config_routes_with(listeners, snapshots, *cfg, *files2, false, nullptr,
            [&](std::size_t idx, config::TunInbound const&) -> std::expected<bool, std::string> {
                trace.push_back(std::format("retry-{}", idx)); return std::unexpected("kernel-drift-restart-required");
            });
        check(!retry_still_bad.has_value() && trace == std::vector<std::string>{"retry-0"} &&
              snapshots.load()->front().generation == 1, "P4A-M15: retry forces kernel update and blocks snapshot on drift");
        trace.clear();
        auto retry_ok = tun_reload.publish_same_config_routes_with(listeners, snapshots, *cfg, *files2, false, nullptr,
            [&](std::size_t idx, config::TunInbound const& tun) -> std::expected<bool, std::string> {
                trace.push_back(std::format("ok-{}", idx)); kernel_inc[idx] = tun.route_includes; return true;
            });
        check(retry_ok.has_value() && trace == std::vector<std::string>{"ok-0", "ok-1"} &&
              !tun_reload.applied_route_sets[0].unknown && !tun_reload.applied_route_sets[1].unknown &&
              snapshots.load()->front().generation == 2, "P4A-M15: reconciliation clears unknown and publishes gen-2");
    }

    // F3-M6: Atomic RuntimeRouteMode prepare/commit & per-generation index isolation on live + staged TCP reload.
    auto test_f3_m6_atomic_route_mode_reload(TempDir const& tmp) -> void {
        auto port = alloc_loopback_port(SOCK_STREAM);
        check(port != 0, "F3-M6 alloc loopback TCP port");
        if (!port) return;

        auto kdl1 = std::format(R"kdl(
inbounds {{ socks5 "in0" {{ listen "127.0.0.1:{}"; authentication "none"; }}; }}
outbounds {{
    direct; block
    socks5 "alpha" {{ server "127.0.0.1:19001"; }}
    socks5 "beta" {{ server "127.0.0.1:19002"; }}
    selector "g" {{ member "alpha"; member "beta"; selected "alpha"; }}
}}
routing {{ final "g"; }})kdl", port);

        // Insert "gamma" before "beta" so "beta" shifts from outbound index 3 -> 4!
        auto kdl2 = std::format(R"kdl(
inbounds {{ socks5 "in0" {{ listen "127.0.0.1:{}"; authentication "none"; }}; }}
outbounds {{
    direct; block
    socks5 "alpha" {{ server "127.0.0.1:19001"; }}
    socks5 "gamma" {{ server "127.0.0.1:19003"; }}
    socks5 "beta" {{ server "127.0.0.1:19002"; }}
    selector "g" {{ member "alpha"; member "gamma"; member "beta"; selected "alpha"; }}
}}
routing {{ final "g"; }})kdl", port);

        auto cfg1 = config::parse_kdl(kdl1);
        auto cfg2 = config::parse_kdl(kdl2);
        check(cfg1.has_value() && cfg2.has_value(),
            cfg1 ? (cfg2 ? "F3-M6 parse configs" : ("F3-M6 cfg2 err: " + cfg2.error())) : ("F3-M6 cfg1 err: " + cfg1.error()));
        if (!cfg1 || !cfg2) return;

        auto idx_b1 = config::distributed_outbound_index(*cfg1, "beta");
        auto idx_b2 = config::distributed_outbound_index(*cfg2, "beta");
        check(idx_b1 == 3 && idx_b2 == 4, "F3-M6 outbound 'beta' shifts from index 3 -> 4");

        // Part A: prepare() + publish_group_routes() + commit() keeps gen-1 and gen-2 isolated atomically.
        {
            cli::run_detail::RuntimeRouteModeController rm;
            rm.sync(*cfg1);
            cli::run_detail::ControlOperations ops;
            std::optional<config::Config> opt_cfg1 = *cfg1;
            std::array<std::string_view, 3> cmd{"mode", "global", "beta"};
            auto sw = rm.handle_command(opt_cfg1, cli::ControlRole::administrator, cmd, ops);
            check(sw.has_value() && rm.shared->mode.load() == rules::RouteMode::global &&
                  rm.shared->global_outbound.load() == 3, "F3-M6A initial global mode -> beta (3)");

            auto srv = relay::Server::create();
            check(bool(srv) && cli::configure_outbounds(**srv, *cfg2, {}).has_value(), "F3-M6A setup server");
            (*srv)->set_runtime_mode(rm.shared);
            std::vector<cli::run_detail::Listener> listeners;
            listeners.push_back(cli::run_detail::make_listener(std::move(*srv), cfg1->inbounds[0]));
            relay::RouteSnapshots snapshots;
            route_config::RouteFiles files{};
            check(cli::run_detail::publish_group_routes(listeners, snapshots, *cfg1, files, false, {}, nullptr, rm.shared).has_value(),
                "F3-M6A publish gen1 snapshot");
            auto snap1 = snapshots.load();
            auto m1 = snap1->front().matcher.match_with_rule({.domain = "example.com", .port = 443, .network = rules::Network::tcp});
            check(m1 && m1->outbound == 3, "F3-M6A gen1 snapshot routes global -> 3");

            auto staged = rm.prepare(*cfg2, true);
            check(staged.global_outbound == 4 && staged.next_shared->global_outbound.load() == 4 &&
                  rm.shared->global_outbound.load() == 3, "F3-M6A prepare builds gen2 mode (4) without mutating gen1 (3)");
            bool gen1_intact_at_publish = false;
            auto hook = [&]() -> std::expected<void, std::string> {
                gen1_intact_at_publish = (snapshots.load()->front().matcher.runtime_mode()->global_outbound.load() == 3);
                return {};
            };
            using Hook = functional::function_ref<std::expected<void, std::string>()>;
            check(cli::run_detail::publish_group_routes(listeners, snapshots, *cfg2, files, false, Hook{hook}, nullptr, staged.next_shared).has_value(),
                "F3-M6A publish gen2 snapshot with staged mode");
            rm.commit(std::move(staged));
            auto snap2 = snapshots.load();
            auto m2 = snap2->front().matcher.match_with_rule({.domain = "example.com", .port = 443, .network = rules::Network::tcp});
            auto m1_after = snap1->front().matcher.match_with_rule({.domain = "example.com", .port = 443, .network = rules::Network::tcp});
            check(gen1_intact_at_publish && m2 && m2->outbound == 4 && m1_after && m1_after->outbound == 3,
                "F3-M6A gen2 snapshot immediately routes -> 4 while retained gen1 stays at -> 3");
            // P4A-M16: CachedUdpRoute invalidates when route generation changes or post-reload RuntimeRouteMode changes.
            cli::tun_enabled::CachedUdpRoute cache;
            net::UdpEndpoint ep{4, {8, 8, 8, 8}, 53}; rules::IngressMetadata in{};
            cache.set_route(ep, in, rules::RouteMode::global, 3, 3, snap1->front().generation);
            check(cache.matches(ep, in, rules::RouteMode::global, 3, snap1->front().generation) &&
                  !cache.matches(ep, in, rules::RouteMode::global, 3, snap2->front().generation) &&
                  !cache.matches(ep, in, rules::RouteMode::global, 4, snap2->front().generation),
                "P4A-M16: TUN UDP cached route invalidates on generation and mode/global changes");
        }

        // Part B: Full dispatch_reload_routes staged TCP generation swap with shifting global outbound index.
        {
            auto cfg_path = (tmp.path / "reload_mode.kdl").string();
            write_file(cfg_path, kdl1);
            logging::Runtime logs; (void)logs.start({});
            cli::run_detail::RuntimeRouteModeController rm;
            rm.sync(*cfg1);
            cli::run_detail::ControlOperations ops;
            std::optional<config::Config> running_cfg = *cfg1;
            std::array<std::string_view, 3> cmd{"mode", "global", "beta"};
            check(rm.handle_command(running_cfg, cli::ControlRole::administrator, cmd, ops).has_value(), "F3-M6B set global=beta");
            auto gen1_mode = rm.shared;

            auto srv = relay::Server::create();
            check(bool(srv) && cli::configure_outbounds(**srv, *cfg1, {}).has_value(), "F3-M6B configure gen1 server");
            auto dns_gen = std::make_unique<relay::SharedDnsGeneration>(1, 1, 0);
            check((*srv)->bind_shared_dns(*dns_gen, 0, 0).has_value(), "F3-M6B bind dns");
            dns_gen->seal();
            auto snapshots = std::make_shared<relay::RouteSnapshots>();
            (*srv)->set_runtime_mode(gen1_mode);
            check((*srv)->set_route_snapshots(snapshots, 0), "F3-M6B set_route_snapshots");
            auto tcp_adm = std::make_shared<relay::TcpAdmission>();
            auto staged_p = (*srv)->stage_tcp(tcp_adm, 1, port, relay::Inbound::socks5, 1, false, std::nullopt, nullptr);
            check(staged_p.has_value() && *staged_p == port, "F3-M6B stage gen1 TCP listener");
            check(tcp_adm->publish(1, []() noexcept {}), "F3-M6B publish gen1 TCP admission");

            std::vector<cli::run_detail::Listener> listeners;
            listeners.push_back(cli::run_detail::make_listener(std::move(*srv), cfg1->inbounds[0]));
            route_config::RouteFiles files{};
            check(cli::run_detail::publish_group_routes(listeners, *snapshots, *cfg1, files, false, {}, nullptr, gen1_mode).has_value(),
                "F3-M6B publish gen1 routes");

            cli::run_detail::ListenerReload lr;
            lr.tcp_admission = tcp_adm;
            lr.listener_grace = std::chrono::milliseconds(500);
            cli::run_detail::TunLiveReload tlr;
            cli::DnsMessageRuntime dns_msgs(logs);
            std::optional<route_config::RouteFiles> group_files = files;
            std::optional<cli::run_detail::OutboundGroupHealth> group_health;
            std::shared_ptr<relay::SnellReplayRegistry> snell_replay;
            std::shared_ptr<platform::network::Monitor> network;
            auto initial = config::reload_identities(kdl1);
            auto ids = config::reload_identities(kdl2);
            if (!initial || !ids) { check(false, "F3-M6 reload identities"); return; }
            lr.dns_policy_identity = initial->dns_policy;
            tlr.tun_live_identity = initial->tun_live;
            std::string identity = initial->full;
            auto sec1 = cli::outbound_secrets_fingerprint(*cfg1);
            std::string secrets_id = sec1 ? *sec1 : std::string{};
            std::shared_ptr<dns::ReverseCache> reverse_cache;
            cli::run_detail::RemoteRulesetManager remote_rs;
            cli::SelectorState sel_state;
            std::vector<std::string> ob_names;
            auto udp = std::make_unique<cli::ShadowsocksUdpRuntime>();
            udp->stage_admission(nullptr, 1);

            write_file(cfg_path, kdl2);
            cli::run_detail::ReloadFiles sources(remote_rs, cfg_path);
            auto res = cli::run_detail::dispatch_reload_routes(lr, tlr,
                {listeners, running_cfg, dns_gen, dns_msgs, snapshots, group_files, group_health,
                 snell_replay, network, identity, logs, reverse_cache, sources, rm.shared},
                kdl2, std::move(*cfg2), std::move(*ids), secrets_id,
                *cli::outbound_secrets_fingerprint(*cfg2), "reload-unavailable",
                false, true, ob_names, rm, sel_state, {}, udp);
            check(res.has_value(), res ? "F3-M6B dispatch_reload_routes succeeded" : ("F3-M6B reload err: " + res.error()));
            if (res) {
                auto new_srv_mode = listeners[0].server->get_runtime_mode();
                auto new_snap_mode = snapshots->load()->front().matcher.runtime_mode();
                auto old_srv_mode = lr.retired_tcp.empty() ? nullptr : lr.retired_tcp.back()->listeners[0].server->get_runtime_mode();
                check(new_srv_mode && new_srv_mode->global_outbound.load() == 4 && new_srv_mode->mode.load() == rules::RouteMode::global,
                    "F3-M6B new active TCP listener carries gen2 global_outbound == 4 immediately");
                check(new_snap_mode && new_snap_mode->global_outbound.load() == 4,
                    "F3-M6B new RouteSnapshot carries gen2 global_outbound == 4 immediately");
                check(old_srv_mode && old_srv_mode.get() == gen1_mode.get() && old_srv_mode->global_outbound.load() == 3,
                    "F3-M6B retired gen1 listener retains old RuntimeRouteMode with index 3");
                check(rm.shared.get() == new_srv_mode.get() && rm.global_outbound_name == "beta",
                    "F3-M6B controller committed gen2 RuntimeRouteMode");
            }
            for (auto& l : listeners) l.server->stop();
            for (auto& r : lr.retired_tcp) for (auto& l : r->listeners) l.server->stop();
            logs.shutdown();
        }
    }

    // F3-M7: Borrowed UDP shutdown retries recoverable scheduler exceptions and never terminates.
    auto test_f3_m7_borrowed_udp_stop_exceptions() -> void {
        // Part A: Mock scheduler throwing transient & permanent system_error on borrowed and owned drain.
        struct MockCtx {
            int poll_throws = 0, run_until_throws = 0, run_throws = 0;
            int poll_calls = 0, run_until_calls = 0, run_calls = 0, run_for_calls = 0, drain_at = 1, ticks = 0;
            bool poll_returns_zero = false, run_returns_zero = false;
            auto restart() -> void {}
            auto poll_one() -> std::size_t {
                ++poll_calls;
                if (poll_throws > 0) { --poll_throws; throw std::system_error(std::make_error_code(std::errc::io_error), "iocp-poll"); }
                if (poll_returns_zero) return 0;
                ++ticks; return 1;
            }
            auto run_one_until(std::chrono::steady_clock::time_point) -> std::size_t {
                ++run_until_calls;
                if (run_until_throws > 0) { --run_until_throws; throw std::system_error(std::make_error_code(std::errc::io_error), "iocp-wait"); }
                if (run_throws > 0) { --run_throws; throw std::system_error(std::make_error_code(std::errc::io_error), "owned-wait"); }
                if (run_returns_zero) return 0;
                ++ticks; return 1;
            }
            auto run() -> std::size_t {
                ++run_calls;
                if (run_throws > 0) { --run_throws; throw std::system_error(std::make_error_code(std::errc::io_error), "owned-run"); }
                if (run_returns_zero) return 0;
                ++ticks; return 1;
            }
            auto run_for(std::chrono::milliseconds) -> std::size_t {
                ++run_for_calls;
                if (run_throws > 0) { --run_throws; throw std::system_error(std::make_error_code(std::errc::io_error), "owned-run-for"); }
                if (run_returns_zero) return 0;
                ++ticks; return 1;
            }
        };
        { MockCtx m{.poll_throws = 3, .drain_at = 2}; check(relay::udp_runtime::drain_udp_stop_context(m, false, [&]() noexcept { return m.ticks >= m.drain_at; }, 16) && m.poll_throws == 0 && m.ticks >= 2, "F3-M7A borrowed poll_one retries"); }
        { MockCtx m{.run_until_throws = 3, .drain_at = 1, .poll_returns_zero = true}; check(relay::udp_runtime::drain_udp_stop_context(m, false, [&]() noexcept { return m.ticks >= m.drain_at; }, 16) && m.run_until_throws == 0 && m.ticks >= 1, "F3-M7A borrowed run_one_until retries"); }
        { MockCtx m{.poll_throws = 100, .drain_at = 999}; check(!relay::udp_runtime::drain_udp_stop_context(m, false, [&]() noexcept { return m.ticks >= m.drain_at; }, 5) && m.poll_calls == 5, "F3-M7A permanent throws bound"); }
        { MockCtx m{.run_throws = 2, .drain_at = 1, .poll_returns_zero = true}; check(relay::udp_runtime::drain_udp_stop_context(m, true, [&]() noexcept { return m.ticks >= m.drain_at; }, 8) && m.run_throws == 0 && m.ticks >= 1, "F3-M7A owned retries"); }
        // P4A-M17: Zero-progress stalls return false cleanly on both borrowed and owned contexts.
        { MockCtx m{.drain_at = 999, .poll_returns_zero = true, .run_returns_zero = true}; check(!relay::udp_runtime::drain_udp_stop_context(m, false, [&]() noexcept { return false; }, 8, 2) && m.run_until_calls == 2, "P4A-M17 borrowed zero-progress bound"); }
        { MockCtx m{.drain_at = 999, .poll_returns_zero = true, .run_returns_zero = true}; check(!relay::udp_runtime::drain_udp_stop_context(m, true, [&]() noexcept { return false; }, 8, 2) && (m.run_calls == 2 || m.run_for_calls == 2 || m.run_until_calls == 2), "P4A-M17 owned zero-progress bound"); }

        // Part B: Real UdpInbounds on a BORROWED corosio::io_context with throwing tasks queued ahead of stop().
        auto udp_port = alloc_loopback_port(SOCK_DGRAM);
        check(udp_port != 0, "F3-M7B alloc loopback UDP port");
        if (!udp_port) return;
        ::corosio::io_context borrowed_ctx;
        auto policy = rules::RouteProgram::compile_policy({}, 0, 2);
        check(bool(policy), "F3-M7B compile policy");
        if (!policy) return;
        std::array<std::uint8_t, 16> psk{};
        psk.fill(0x2a);
        relay::udp_runtime::UdpInbounds inbounds(borrowed_ctx);
        auto added = inbounds.add(psk, udp_port, *policy);
        check(added.has_value(), added ? "F3-M7B add listener" : added.error());
        relay::DnsRouting dns_cfg;
        dns_cfg.servers.push_back({});
        auto started = inbounds.start(dns_cfg);
        check(!started, started ? ("F3-M7B start failed: " + started.message()) : "F3-M7B start on borrowed io_context");
        if (!started) {
            // Drive the borrowed context briefly so the UDP listener's recv & timer coroutines suspend in the kernel.
            inbounds.poll(std::chrono::milliseconds(5));
            struct ThrowingCoro {
                struct promise_type {
                    auto get_return_object() noexcept -> ThrowingCoro { return {std::coroutine_handle<promise_type>::from_promise(*this)}; }
                    auto initial_suspend() noexcept -> std::suspend_always { return {}; }
                    auto final_suspend() noexcept -> std::suspend_always { return {}; }
                    auto return_void() noexcept -> void {}
                    auto unhandled_exception() -> void { throw; }
                };
                std::coroutine_handle<promise_type> h;
                ThrowingCoro(std::coroutine_handle<promise_type> handle) noexcept : h(handle) {}
                ThrowingCoro(ThrowingCoro&& o) noexcept : h(std::exchange(o.h, {})) {}
                ThrowingCoro& operator=(ThrowingCoro&&) = delete;
                ~ThrowingCoro() { if (h) h.destroy(); }
            };
            auto make_thrower = [](int& count) -> ThrowingCoro { ++count; throw std::system_error(std::make_error_code(std::errc::io_error), "injected"); co_return; };
            int thrown_count = 0; std::vector<ThrowingCoro> throwers;
            for (int i = 0; i < 4; ++i) { throwers.push_back(make_thrower(thrown_count)); borrowed_ctx.get_executor().post(throwers.back().h); }
            // P4A-M17: Exceeding max_consecutive_errors returns false, retains undrained listener safely,
            // blocks restart, and allows a later stop() retry to finish draining without std::terminate().
            bool const first_stop = inbounds.stop(2, 2);
            check(!first_stop && !inbounds.drained() && thrown_count == 2 &&
                  inbounds.start(dns_cfg) == std::errc::operation_in_progress,
                "P4A-M17 incomplete stop() returns false, retains listener, and rejects restart");
            bool const second_stop = inbounds.stop(16, 16);
            check(second_stop && inbounds.drained() && thrown_count == 4,
                "P4A-M17 retry stop() survived remaining throws and fully drained UDP listener");
            // Prove the same UdpInbounds cleanly restarts and stops again afterward.
            auto restarted = inbounds.start(dns_cfg);
            check(!restarted && inbounds.stop() && inbounds.drained(), "F3-M7B clean restart and second stop()");
        }
        // P4B-M5: Verify net::stream_datagrams::Server::sending stays true while process() awaits routing.
        {
            ::corosio::io_context sd_ctx; relay::Session sd_sess(sd_ctx);
            struct DummyIn { auto send_packet(net::ProxyAddress const&, std::span<std::uint8_t const>) -> ::capy::task<bool> { co_return true; } } in;
            bool saw_sending = false;
            auto pol = rules::RouteProgram::compile_policy({}, 0, 2);
            ::capy::async_event resolving, release;
            auto resolver = [&](std::string, std::uint16_t, std::chrono::steady_clock::time_point)
                -> ::capy::task<std::expected<std::vector<::corosio::endpoint>, std::error_code>> {
                resolving.set(); (void)co_await release.wait();
                co_return std::vector<::corosio::endpoint>{};
            };
            net::stream_datagrams::Server<relay::Session, DummyIn, decltype(resolver)> st(sd_sess, sd_ctx, in, *pol, std::move(resolver), net::DatagramFraming{});
            net::ProxyAddress dom{}; dom.family = net::ProxyAddressFamily::domain; dom.length = 7; dom.port = 53;
            std::ranges::copy(std::string_view("a.local"), dom.bytes.begin());
            st.pending.push_back({dom, {1, 2, 3}, std::chrono::steady_clock::now()}); st.pending_bytes += 3;
            bool proc_done = false;
            ::capy::run_async(sd_ctx.get_executor(), [&](auto) { proc_done = true; }, [&](std::exception_ptr) noexcept { proc_done = true; })(net::stream_datagrams::process(st));
            auto observe = [&]() -> ::capy::task<> {
                (void)co_await resolving.wait();
                saw_sending = st.pending.empty() && st.sending;
                sd_sess.close(); st.cancel(); release.set();
            };
            ::capy::run_async(sd_ctx.get_executor())(observe());
            sd_ctx.run_for(std::chrono::seconds(2));
            check(saw_sending && !st.sending && proc_done, "P4B-M5: stream_datagrams sending flag blocks fast-path while routing is suspended");
        }
    }
}

auto main() -> int {
    try {
        TempDir tmp("nexus-f3-reload-udp");
        test_f3_m5_tun_throw_rollback(tmp); test_f3_m6_atomic_route_mode_reload(tmp); test_f3_m7_borrowed_udp_stop_exceptions();
        f3_reload_r2_b2_detail::run_f3_reload_r2_b2_tests(check);
    } catch (std::exception const& e) { std::cerr << "UNCAUGHT EXCEPTION: " << e.what() << '\n'; return 1; }
    if (g_failures != 0) { std::cerr << "f3_reload_udp_audit_unit: FAIL (" << g_failures << " failures)\n"; return 1; }
    std::println("f3_reload_udp_audit_unit: ALL PASSED (F3-M5/M6/M7 + P4A-M15/M16/M17 + P4B-M5)");
    return 0;
}
