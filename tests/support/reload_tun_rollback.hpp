#pragma once

namespace {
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
            listeners.push_back({std::move(*s), 0, relay::Inbound::request});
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
}
