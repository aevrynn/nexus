#pragma once

auto test_r3_p2_2_group_health_network_generation() -> void {
    constexpr std::string_view kdl = R"kdl(schema-version 1; role "client"
inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds {
    direct; block
    socks5 "node-a" { server "127.0.0.1:1081"; }
    url-test "auto-grp" { member "node-a"; probe-url "http://127.0.0.1:80/204"; probe-interval-ms 60000; probe-timeout-ms 1000; }
}
routing { final "auto-grp"; })kdl";
    auto parsed = config::parse_kdl(kdl);
    expect(parsed && !parsed->direct_network.has_value(), "ordinary config has no direct_network");
    auto health = cli::run_detail::OutboundGroupHealth::create(*parsed);
    expect(health.has_value(), "create health");

    platform::network::Snapshot net_snap{};
    net_snap.generation = 1;
    auto t0 = std::chrono::steady_clock::now();
    std::vector<std::shared_ptr<relay::OutboundProbe>> probes;
    (void)health->poll([&](std::shared_ptr<relay::OutboundProbe> p) { probes.push_back(std::move(p)); return true; },
        *parsed, std::optional<std::uint64_t>(net_snap.generation), t0);
    expect(probes.size() == 1, "enqueued probe with net_gen=1");
    probes[0]->result.store(22, std::memory_order_release);
    probes[0]->status_code.store(204, std::memory_order_relaxed);
    (void)health->poll([](std::shared_ptr<relay::OutboundProbe>) { return true; },
        *parsed, std::optional<std::uint64_t>(net_snap.generation), t0 + std::chrono::milliseconds(50));

    auto srv = relay::Server::create();
    std::vector<cli::run_detail::Listener> listeners;
    listeners.push_back({std::move(*srv), 1080, relay::Inbound::socks5});
    std::optional<config::Config> running = *parsed;
    cli::run_detail::ControlOperations ops;
    cli::LocalControl ctrl;
    auto names = cli::outbound_names(*running);
    auto pub = [](config::Config const&, std::string_view, std::string_view, bool) -> std::expected<bool, std::string> { return true; };

    std::array<std::string_view, 2> cmd_gh{"group-health", "auto-grp"};
    auto gh = cli::run_detail::control_request(listeners, running, 1, names, cmd_gh, pub, std::nullopt,
        &net_snap, &*health, cli::ControlRole::administrator, ops, ctrl);
    expect(gh && gh->contains("member=node-a state=up") && !gh->contains("state=stale"),
        "R3 P2-2 control `group-health` reports up (not stale) with net_gen=1 and no direct_network");

    auto http_snap = cli::run_detail::build_control_api_snapshot(listeners, running, 1, names, &net_snap, &*health,
        ops, ctrl, nullptr, control_api::SnapshotFields::groups);
    expect(http_snap.groups.size() == 1 && http_snap.groups[0].members.size() == 1 &&
           http_snap.groups[0].members[0].state == "up",
        "R3 P2-2 HTTP /v1/outbounds reports up (not stale) with net_gen=1 and no direct_network");

    auto before = health->version();
    auto ticket = ops.track_probe(health->trigger_probe(0));
    auto state = [&](auto id) { return ops.operation(std::to_string(id)).value_or(""); };
    expect(ops.track_probe(health->trigger_probe(0)) == ticket, "queued requests coalesce");
    (void)health->poll([](auto) { return false; }, *parsed, net_snap.generation, t0 + std::chrono::seconds(1));
    auto poll = [&] {
        (void)health->poll([&](auto p) { probes.push_back(std::move(p)); return true; },
            *parsed, net_snap.generation, t0 + std::chrono::seconds(1));
    };
    poll();
    expect(health->version() > before, "probe changes the group snapshot version");
    auto next = ops.track_probe(health->trigger_probe(0));
    expect(next != ticket && state(ticket).contains("state=pending"), "in-flight probe needs fresh round");
    probes.back()->result.store(22, std::memory_order_release);
    poll();
    expect(state(ticket).contains("state=succeeded") && state(next).contains("state=pending"), "matching round only");
    before = health->version();
    auto queued = ops.track_probe(health->trigger_probe(0));
    health->invalidate_network();
    expect(state(queued).contains("state=failed"), "network switch also drops queued manual rounds");
    cli::run_detail::AdHocOutboundProber adhoc;
    auto submit = [&] { return adhoc.enqueue(*parsed, "node-a", {}, {}, {}, true).has_value(); };
    expect(submit() && submit() && submit(), "three manual probes queued");
    std::vector<std::shared_ptr<relay::OutboundProbe>> late;
    adhoc.poll([&](auto p) {
        if (late.size() == 2) return false;
        late.push_back(std::move(p));
        return true;
    });
    adhoc.invalidate_network();
    expect(late.size() == 2 && late[0]->stop.stop_requested() && late[1]->stop.stop_requested() &&
           !adhoc.has_pending(), "retire all active and queued manual probes");
    late[0]->result.store(50);
    expect(adhoc.result(1) == std::unexpected(std::string("network-changed")) &&
           adhoc.result(2) == std::unexpected(std::string("network-changed")) &&
           adhoc.result(3) == std::unexpected(std::string("network-changed")), "ignore stale completions");
    expect(submit() && adhoc.result(4).value_or("").contains("state=pending"), "new network accepts fresh probes");
    expect(health->version() > before, "network changes invalidate the group snapshot");
    auto after = health->observe(*parsed, 0, 0, net_snap.generation);
    expect(after.state == "unknown" && !after.latency_ms && !health->best_up_member(*parsed, 0, net_snap.generation),
        "manual resume without a new OS generation must drop old latency and selection inputs");
    health = cli::run_detail::OutboundGroupHealth::create(*parsed);
    expect(state(next).contains("state=failed"), "discarded probe is terminal");

    cli::run_detail::ControlOperations ops2;
    auto meta1 = cli::run_detail::build_control_api_snapshot(listeners, running, 1, names, nullptr, nullptr,
        ops, ctrl, nullptr, control_api::SnapshotFields::meta);
    auto meta2 = cli::run_detail::build_control_api_snapshot(listeners, running, 1, names, nullptr, nullptr,
        ops2, ctrl, nullptr, control_api::SnapshotFields::meta);
    expect(!meta1.instance.empty() && !meta2.instance.empty() && meta1.instance != meta2.instance,
        "R4 P2-5 HTTP-only snapshot returns distinct non-empty instance_id across startups");
    std::cout << "  [PASS] R3 P2-2 group health (up, not stale) & R4 P2-5 HTTP-only unique non-empty instance_id\n";
}

auto test_manual_probe_deadlines(config::Config const& cfg) -> void {
    using namespace std::chrono_literals;
    cli::run_detail::AdHocOutboundProber prober;
    auto submit = [&] { return prober.enqueue(cfg, "node", {}, 500, {}, true); };
    for (std::size_t i = 0; i < prober.kMaxPending; ++i)
        expect(submit().has_value(), "fill shared probe budget");
    auto now = std::chrono::steady_clock::now();
    std::vector<std::shared_ptr<relay::OutboundProbe>> accepted;
    std::size_t attempts = 0;
    auto admit = [&](auto p) {
        ++attempts;
        if (accepted.size() == 2) return false;
        accepted.push_back(std::move(p));
        return true;
    };
    prober.poll(admit, now);
    expect(accepted.size() == 2 && attempts == 3 && submit() == std::unexpected(std::string("probe-busy")),
           "parallel admission stops at the first refusal and never exceeds the total budget");
    accepted[1]->status_code.store(204, std::memory_order_relaxed);
    accepted[1]->result.store(2, std::memory_order_release);
    prober.poll(admit, now + 30ms);
    expect(prober.result(2).value_or("").contains("state=up latency-ms=0 status-code=204") &&
           prober.result(1).value_or("").contains("state=pending"), "later probe completes independently");
    expect(submit().has_value(), "completed probe frees one slot");
    prober.poll(admit, now + 2s);
    expect(accepted[0]->stop.stop_requested() && !accepted[1]->stop.stop_requested() &&
           prober.result(1).value_or("").contains("state=down"), "cancel the expired probe only");
    accepted[0]->result.store(70);
    accepted.clear();
    prober.poll(admit, now + 3s);
    expect(accepted.size() == 2 && accepted[0]->deadline == now + 3500ms &&
           accepted[1]->deadline == now + 3500ms && prober.result(1).value_or("").contains("state=down"),
           "queue time does not consume a probe deadline and late results are ignored");
    prober.poll(admit, now + 61s);
    expect(!prober.has_pending() && prober.result(5).value_or("").contains("state=down"),
           "expire unadmitted work independently of the measurement budget");
}

auto test_group_probe_deadlines() -> void {
    using namespace std::chrono_literals;
    using Health = cli::run_detail::OutboundGroupHealth;
    constexpr std::string_view kdl = R"kdl(schema-version 1; role "client"
inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds {
    direct; block
    socks5 "node" { server "127.0.0.1:1081"; }
    url-test "first" { member "node"; probe-url "http://127.0.0.1:80/204"; probe-timeout-ms 1000; }
    url-test "second" { member "node"; probe-url "http://127.0.0.1:80/204"; probe-timeout-ms 1000; }
}
routing { final "first"; })kdl";
    auto cfg = config::parse_kdl(kdl);
    expect(cfg.has_value(), cfg ? "" : cfg.error());
    test_manual_probe_deadlines(*cfg);
    auto now = std::chrono::steady_clock::now();
    auto health = Health::create(*cfg, now);
    expect(health.has_value(), "create group health with two jobs");
    cli::run_detail::ControlOperations ops;
    auto state = [&](auto id) { return ops.operation(std::to_string(id)).value_or(""); };
    auto id = ops.track_probe(health->trigger_probe(0, now));
    std::shared_ptr<relay::OutboundProbe> stalled;
    auto accept = [&](auto probe) { stalled = std::move(probe); return true; };
    (void)health->poll(accept, *cfg, 1, now);
    expect(stalled && state(id).contains("state=pending"), "started a probe");
    (void)health->poll(accept, *cfg, 1, now + 999ms);
    expect(state(id).contains("state=pending"), "do not expire before deadline");
    (void)health->poll(accept, *cfg, 1, now + 1001ms);
    expect(state(id).contains("state=succeeded") && health->observe(*cfg, 0, 0, 1).state == "down",
        "missing result expires as a failed measurement, completing the round");
    stalled->result.store(17, std::memory_order_release);
    auto rejected = ops.track_probe(health->trigger_probe(1, now + 2s));
    auto reject = [](auto) { return false; };
    (void)health->poll(reject, *cfg, 1, now + 2s);
    (void)health->poll(reject, *cfg, 1, now + 2500ms);
    expect(state(rejected).contains("state=pending"), "queue pressure permits a retry");
    (void)health->poll(reject, *cfg, 1, now + 3s);
    expect(state(rejected).contains("state=failed") && health->observe(*cfg, 1, 0, 1).state == "unknown",
        "a saturated queue must release other groups without blaming the node");
    expect(health->observe(*cfg, 0, 0, 1).state == "down", "late completion cannot resurrect expired data");
    auto resumed = ops.track_probe(health->trigger_probe(0, now + 4s));
    (void)health->poll(accept, *cfg, 1, now + 4s);
    (void)health->poll(accept, *cfg, 2, now + 4010ms);
    expect(state(resumed).contains("state=failed"), "a network switch immediately retires the old round");
}

auto test_outbound_traffic() -> void {
    relay::OutboundTraffic totals;
    auto bind = [&](std::vector<std::string> names) {
        auto server = relay::Server::create_routing_only();
        expect(server && (*server)->enable_traffic_stats(0, totals.bind(names)), "bind generation counters");
        return std::move(*server);
    };
    auto first = bind({"local", "drop", "a", "b"});
    auto flow = first->track_traffic(relay::TrafficProtocol::socks_udp, relay::ConnectPath::datagrams, {}, 443);
    flow.count(true, 7, true, 2);
    flow.count(false, 8, true, 3);
    auto second = bind({"local", "drop", "b", "a"});
    auto next = second->track_traffic(relay::TrafficProtocol::socks5, relay::ConnectPath::direct, {}, 443);
    next.count(true, 6, false);
    next.count(false, 3, true, 3);
    flow.count(true, 2, true, 2);
    flow.count(false, 1, true, 999);
    flow = {};
    first.reset();
    std::map<std::string, std::pair<std::uint64_t, std::uint64_t>> rows;
    totals.snapshot([&](auto const& tag, auto up, auto down) { rows[tag] = {up, down}; });
    expect(rows == decltype(rows){{"local", {6, 0}}, {"a", {9, 3}}, {"b", {0, 8}}, {"", {0, 1}}},
        "closed and active bytes follow leaf tags across listener replacement");
    auto table = totals.bind(std::array<std::string, 2>{"local", "drop"});
    {
        std::vector<std::jthread> writers;
        for (unsigned i=0; i<40; ++i) writers.emplace_back([&,i] {
            for (unsigned j=0; j<1000; ++j) relay::OutboundTraffic::count(*table, 0, i%2==0, 3);
        });
    }
    totals.snapshot([&](auto const& tag, auto up, auto down) { rows[tag] = {up, down}; });
    expect(rows.at("local")==std::pair<std::uint64_t,std::uint64_t>{60006,60000},
        "direct counters survive concurrent workers, lane reuse and worker exit");
}
