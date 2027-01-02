#pragma once

auto test_selector_restore_after_reload() -> void {
    auto base = config::parse_kdl(R"(
inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; } }
outbounds {
    direct
    block
    socks5 "tcp" { server "127.0.0.1:1081"; }
    socks5 "long-datagram-member-surviving-the-reload" { server "127.0.0.1:1082"; udp #true; }
    selector "manual" { members "direct" "tcp"; }
    selector "final" { members "manual" "block"; }
    url-test "auto" {
        members "direct" "tcp" "long-datagram-member-surviving-the-reload"
        probe-url "http://127.0.0.1:80/204"
    }
}
routing { final "final"; }
)");
    expect(base.has_value(), base ? "" : base.error());
    constexpr std::string_view datagram = "long-datagram-member-surviving-the-reload";
    auto prior = *base;
    auto& automatic = prior.selectors[2];
    automatic.selected = "tcp";
    automatic.selected_udp = datagram;
    std::array choices{
        cli::SelectorChoice{"final", "block"},
        cli::SelectorChoice{"manual", "tcp"},
        cli::SelectorChoice{"auto", "tcp"},
        cli::SelectorChoice{"removed", "gone"},
    };
    std::vector<cli::SelectorChoice> stale;
    auto restored = *base;
    cli::run_detail::restore_selector_choices(restored, choices, nullptr, &stale, &prior);
    expect(stale.size() == 3 && stale[0].group == "auto" && stale[1].group == "removed" &&
           stale[2].group == "final" && stale[2].member == "block", "prune invalid choices before incompatible ones");
    expect(config::selected_outbound(restored, "auto") == "tcp" &&
           config::selected_udp_outbound(restored, "auto") == datagram &&
           config::selected_outbound(restored, "final") == "tcp" &&
           restored.default_outbound == config::configured_outbound_index(restored, "tcp"),
           "automatic and compatible manual choices survive an invalid final selection");
    expect(base->default_outbound == 0 && config::selected_outbound(*base, "manual") == "direct" &&
           config::selected_outbound(*base, "auto") == "direct", "retries leave the source configuration intact");
    auto tags = cli::run_detail::build_group_tag_map(restored);
    expect(tags && tags->default_group == 1, "selector index resolves a nested default group");

    // An older generation may have a different declaration order or no name index.
    automatic.selected = "deleted";
    std::swap(prior.selectors[0], prior.selectors[2]);
    expect(config::selector_index(prior, "auto") == 0, "a reordered selector resolves by name");
    auto udp_only = *base;
    cli::run_detail::restore_selector_choices(udp_only, {}, nullptr, nullptr, &prior);
    expect(config::selected_outbound(udp_only, "auto") == "direct" &&
           config::selected_udp_outbound(udp_only, "auto") == datagram,
           "a removed TCP member does not discard the surviving UDP selection");
    prior.selectors[0].selected = "tcp";
    prior.selectors[0].selected_udp = "deleted";
    prior.selector_index.clear();
    auto tcp_only = *base;
    cli::run_detail::restore_selector_choices(tcp_only, {}, nullptr, nullptr, &prior);
    expect(config::selected_outbound(tcp_only, "auto") == "tcp" &&
           config::selected_udp_outbound(tcp_only, "auto") == "direct",
           "an unavailable UDP member preserves the new default");
    config::SelectorUpdate invalid{base->selectors.size(), 0};
    expect(!config::reselect_outbounds(*base, std::span(&invalid, 1)), "reject stale selector indices");
    invalid = {0, base->selectors[0].members.size()};
    expect(!config::reselect_outbounds(*base, std::span(&invalid, 1)), "reject stale member indices");

    base->physical_index.clear();
    base->selector_index.clear();
    config::SelectorUpdate manual{0, 1};
    auto rebuilt = config::reselect_outbounds(*base, std::span(&manual, 1));
    expect(rebuilt && rebuilt->selector_index.size() == base->selectors.size() &&
           rebuilt->default_outbound == config::configured_outbound_index(*rebuilt, "tcp"),
           "reselection rebuilds missing indices before binding nested groups");
    std::optional<config::Config> running(std::move(*rebuilt));
    auto health = cli::run_detail::OutboundGroupHealth::create(*running);
    expect(health.has_value(), health ? "" : health.error());
    auto names = route_config::outbound_names(*running);
    std::vector<cli::run_detail::Listener> listeners;
    cli::run_detail::ControlOperations operations;
    cli::LocalControl control;
    auto run = [&](std::string_view group, std::string_view member, auto& publish) {
        std::array<std::string_view, 3> command{"select", group, member};
        return cli::run_detail::control_request(listeners, running, 1, names, command, publish, std::nullopt,
            nullptr, &*health, cli::ControlRole::administrator, operations, control);
    };
    auto reject = [](config::Config const& staged, std::string_view group, std::string_view member, bool persist)
        -> std::expected<bool, std::string> {
        expect(!persist && config::selected_outbound(staged, group) == member, "automatic override is staged first");
        return std::unexpected("publish rejected");
    };
    auto failed = run("auto", "tcp", reject);
    expect(!failed && failed.error() == "publish rejected" && !health->override_member(2) &&
           config::selected_outbound(*running, "auto") == "direct", "failed publication preserves choice and override");
    auto uncertain = [](config::Config const&, std::string_view, std::string_view, bool persist)
        -> std::expected<bool, std::string> {
        expect(persist, "manual choices request persistence");
        return false;
    };
    auto active = run("manual", "direct", uncertain);
    expect(!active && active.error() == "selector-active-persistence-uncertain" &&
           config::selected_outbound(*running, "manual") == "direct", "uncertain persistence keeps published choice");
}

auto test_r3_p2_2_group_health_network_generation() -> void {
    constexpr std::string_view kdl = R"kdl(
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
    listeners.push_back({std::move(*srv), 1080, relay::Inbound::request});
    std::optional<config::Config> running = *parsed;
    cli::run_detail::ControlOperations ops;
    cli::LocalControl ctrl;
    auto names = route_config::outbound_names(*running);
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
    auto metrics = [&] {
        return cli::run_detail::build_control_api_snapshot(listeners, running, 1, names, &net_snap, &*health,
            ops, ctrl, nullptr, control_api::SnapshotFields::listeners | control_api::SnapshotFields::metrics);
    };
    auto counts = metrics();
    expect(counts.control_generation == ops.generation() && counts.groups.size() == 1 &&
           counts.groups[0].members_up == 1 && counts.groups[0].members.empty() &&
           counts.groups[0].name == "auto-grp" && counts.groups[0].mode == "url-test",
           "metrics use per-group counts without allocating member rows");
    ++net_snap.generation;
    expect(metrics().groups[0].members_up == 0, "stale network generation does not count as up");
    --net_snap.generation;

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

auto test_group_health_distribution() -> void {
    using namespace std::chrono_literals;
    using Health = cli::run_detail::OutboundGroupHealth;
    constexpr std::string_view kdl = R"kdl(
inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds {
    direct; block
    socks5 "tcp" { server "127.0.0.1:1081"; }
    socks5 "a" { server "127.0.0.1:1082"; udp #true; }
    socks5 "b" { server "127.0.0.1:1083"; udp #true; }
    selector "alias" { member "a"; member "b"; selected "a"; }
    load-balance "bal" {
        member "tcp"; member "a"; member "alias"; member "b"
        probe-url "http://127.0.0.1:80/204"; probe-concurrency 4
    }
}
routing { final "bal"; })kdl";
    auto cfg = config::parse_kdl(kdl);
    expect(cfg.has_value(), cfg ? "" : cfg.error());
    auto now = std::chrono::steady_clock::now();
    auto health = Health::create(*cfg, now);
    auto original = config::outbound_distribution(*cfg);
    auto bal = config::distributed_outbound_index(*cfg, "bal");
    using Ids = std::vector<std::size_t>;
    expect(health && original && bal && original->groups[1] == Ids{2, 3, 3, 4} &&
           original->udp_groups[1] == Ids{3, 3, 4}, "mixed group has two aliases of one UDP-capable leaf");
    auto leaf = cli::run_detail::resolve_outbound_member_meta(*cfg, "a", 3);
    auto alias = cli::run_detail::resolve_outbound_member_meta(*cfg, "alias", 3);
    expect(leaf.type == "socks5" && alias.type == "selector",
           "group display distinguishes a selector from its observed leaf");
    std::vector<std::shared_ptr<relay::OutboundProbe>> probes;
    auto accept = [&](auto p) { probes.push_back(std::move(p)); return true; };
    auto complete = [&](std::array<std::uint32_t, 4> results) {
        expect(probes.size() == results.size(), "one probe per group member");
        for (std::size_t i = 0; i < probes.size(); ++i) probes[i]->result.store(results[i]);
        probes.clear();
    };
    (void)health->poll(accept, *cfg, 1, now);
    complete({14, 1, 1, 20});
    auto change = health->poll(accept, *cfg, 1, now + 1ms);
    auto filtered = health->filter_distribution(*cfg, original);
    expect(change && change->demoted_members == Ids{1, 2} && filtered->groups[1] == Ids{2, 4} &&
           filtered->udp_groups[1] == Ids{4} && filtered->deterministic(*bal, true) &&
           !filtered->deterministic(*bal) && filtered->choose(*bal, "test.example", true) == 4 &&
           original->udp_groups[1] == Ids{3, 3, 4}, "publish TCP and UDP health without mutating the source");

    auto reordered = *cfg;
    std::swap(reordered.selectors[1].members.front(), reordered.selectors[1].members.back());
    auto restored = health->reconciled(reordered, *cfg);
    expect(restored && restored->observe(reordered, 1, 0, 1).latency_ms == 18, "reload matches samples by name");
    auto dist = restored->filter_distribution(reordered, config::outbound_distribution(reordered));
    expect(dist->groups[1] == Ids{4, 2} && dist->udp_groups[1] == Ids{4}, "reload keeps both health masks");
    ++reordered.tcp_proxy_outbounds[2].config.port;
    auto moved = health->reconciled(reordered, *cfg);
    expect(moved && moved->observe(reordered, 1, 0, 1).state == "unknown" &&
           moved->observe(reordered, 1, 1, 1).state == "down", "a changed server only invalidates its own sample");
    reordered.selectors[1].probe.url += "?changed";
    auto reset = health->reconciled(reordered, *cfg);
    expect(reset && reset->observe(reordered, 1, 3, 1).state == "unknown", "changed probe cannot reuse latency");

    (void)health->record_dial_failure(*cfg, "bal", "b", 1, now + 2ms);
    filtered = health->filter_distribution(*cfg, original);
    expect(filtered->groups[1] == Ids{2} && filtered->udp_groups[1] == original->udp_groups[1],
           "when every UDP member is down keep UDP candidates instead of falling back to TCP-only");
    (void)health->trigger_probe(1, now + 3ms);
    (void)health->poll(accept, *cfg, 1, now + 3ms);
    (void)health->record_dial_failure(*cfg, "bal", "alias", 1, now + 4ms);
    expect(probes.size() == 4 && probes[2]->stop.stop_requested(), "dial failure cancels the older alias probe");
    complete({15, 20, 10, 30});
    (void)health->poll(accept, *cfg, 1, now + 5ms);
    filtered = health->filter_distribution(*cfg, original);
    expect(health->observe(*cfg, 1, 2, 1).state == "down" && filtered->groups[1] == Ids{2, 3, 4} &&
           filtered->udp_groups[1] == Ids{3, 4}, "late success cannot restore a failed alias or suppress its peer");

    auto failed = health->record_dial_failure_by_index(*cfg, "bal", 3, 1, now + 5ms);
    filtered = health->filter_distribution(*cfg, original);
    expect(failed && filtered->groups[1] == Ids{2, 4} && filtered->udp_groups[1] == Ids{4} &&
           health->observe(*cfg, 1, 1, 1).state == "down" && health->observe(*cfg, 1, 2, 1).state == "down",
           "a physical dial failure must demote every alias of the failed outbound");
    auto requested = *cfg;
    requested.selectors[0].selected = "b";
    auto changed = config::reselect_outbounds(*cfg, requested);
    expect(changed.has_value(), changed ? "" : changed.error());
    auto restored_alias = health->reconciled(*changed, *cfg);
    auto updated = config::outbound_distribution(*changed);
    expect(restored_alias && restored_alias->observe(*changed, 1, 2, 1).state == "unknown" &&
           restored_alias->filter_distribution(*changed, updated)->udp_groups[1] == Ids{4, 4},
           "a changed alias cannot inherit its previous leaf's failure on reload");
    auto ticket = health->trigger_probe(1, now + 6ms);
    (void)health->poll(accept, *cfg, 1, now + 6ms);
    complete({14, 10, 1, 40});
    expect(!health->poll(accept, *changed, 1, now + 7ms) && ticket && !*ticket &&
           health->observe(*changed, 1, 2, 1).state == "unknown", "ignore a round with a stale nested selector");
    (void)health->poll(accept, *changed, 1, now + 8ms);
    complete({14, 1, 1, 40});
    auto retried = health->poll(accept, *changed, 1, now + 9ms);
    expect(*ticket && retried && health->observe(*changed, 1, 2, 1).outbound == 4 &&
           health->filter_distribution(*changed, updated)->udp_groups[1] == Ids{4},
           "a failure on the new leaf must publish even when the old mask had the same bits");

    (void)health->trigger_probe(1, now + 10ms);
    (void)health->poll(accept, *changed, 1, now + 10ms);
    auto staged = health->reconciled(*changed, *changed);
    expect(staged && probes.size() == 4 && !probes[0]->stop.stop_requested(), "staging keeps live probes");
    *health = std::move(*staged);
    expect(std::ranges::all_of(probes, [](auto const& p) { return p->stop.stop_requested(); }),
           "committing reload retires every old probe");
    probes.clear();

    auto& automatic = cfg->selectors[1];
    automatic.mode = config::OutboundGroupMode::url_test;
    automatic.selected = automatic.selected_udp = "b";
    auto bound = config::bind_outbound_selectors(*cfg, cfg->direct_outbound_name, cfg->block_outbound_name);
    expect(bound.has_value(), bound ? "" : bound.error());
    auto url_test = Health::create(*cfg, now);
    expect(url_test.has_value(), "create automatic group");
    (void)url_test->poll(accept, *cfg, std::nullopt, now);
    complete({15, 1, 1, 1});
    auto split = url_test->poll(accept, *cfg, std::nullopt, now + 1ms);
    expect(split && split->member == "tcp" && split->udp_member == "b",
           "when UDP probes all fail a TCP-only winner must not take over UDP");
    (void)url_test->poll(accept, *cfg, 1, now + 2ms);
    expect(probes.size() == 4 && url_test->observe(*cfg, 1, 0, 1).state == "unknown",
           "gaining a network generation invalidates completed samples even between rounds");
}

auto test_group_probe_deadlines() -> void {
    test_group_health_distribution();
    using namespace std::chrono_literals;
    using Health = cli::run_detail::OutboundGroupHealth;
    constexpr std::string_view kdl = R"kdl(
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
    auto retired = stalled;
    (void)health->poll(accept, *cfg, 2, now + 4010ms);
    expect(state(resumed).contains("state=failed") && retired->stop.stop_requested() && stalled != retired,
           "a network switch immediately retires the old round");
    retired->result.store(12);
    (void)health->poll(accept, *cfg, 2, now + 4020ms);
    expect(health->observe(*cfg, 0, 0, 2).state == "unknown" && !health->best_up_member(*cfg, 0, 2),
           "a retired network's late reply cannot become a candidate on the new network");
}

auto test_outbound_traffic() -> void {
    relay::OutboundTraffic totals;
    auto bind = [&](std::vector<std::string> names) {
        auto server = relay::Server::create_routing_only();
        expect(server && (*server)->enable_traffic_stats(0, totals.bind(names)), "bind generation counters");
        return std::move(*server);
    };
    auto first = bind({"local", "drop", "a", "b"});
    auto flow = first->track_traffic(relay::TrafficProtocol::plugin_udp, relay::ConnectPath::datagrams, {}, 443);
    flow.count(true, 7, true, 2);
    flow.count(false, 8, true, 3);
    auto second = bind({"local", "drop", "b", "a"});
    auto next = second->track_traffic(relay::TrafficProtocol::plugin, relay::ConnectPath::direct, {}, 443);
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
