#pragma once

auto test_tun_dns_listener_order() -> void {
    auto config_for = [](std::string_view host, unsigned port, bool resolved) {
        return config::parse_kdl(std::format(R"(
inbounds {{ tun "tun0" {{
    inet4-address "198.18.0.1/24"
    inet6-address "fd00::1/64"
    {}
}} }}
outbounds {{ direct; }}
dns {{
    listen host="{}" port={}
    servers {{ udp "local" host="192.0.2.1"; }}
    final "local"
}}
routing {{ final "direct"; }}
)", resolved ? "auto-route #true; strict-route #true; host-dns \"resolved\"" : "", host, port));
    };
    for (auto host:{"198.18.0.1","fd00::1","127.0.0.1"}) {
        auto config=config_for(host,5353,false);
        expect(config && config->inbounds.front().tun, "DNS listener without host DNS");
        auto const& tun=*config->inbounds.front().tun;
        expect(!tun.host_dns_resolved &&
               tun.dns_listener_address==(std::string_view(host)=="127.0.0.1" ? "" : host),
               "defer only listeners bound to TUN addresses");
    }
    expect(!config_for("198.18.0.1",5353,true) && !config_for("127.0.0.1",53,true),
           "resolved integration still requires port 53 on the TUN address");
}

auto test_live_reload_compatibility() -> void {
    using namespace cli::run_detail;
    TempDir tmp("reload_compatibility");
    auto path = tmp.path / "next.kdl";
    logging::Runtime logs;
    auto fingerprint = [](config::Config const&) -> std::expected<std::string, std::string> {
        return std::string("same");
    };
    auto preflight = [&](config::Config const& running, config::ReloadIdentities const& current,
                         std::string_view next, bool tcp) {
        write_text(path, next);
        return preflight_reload_outcome(logs, path.string(), false, {}, running, tcp, !tcp, "same",
            fingerprint, current.full, current.tun_live);
    };
    auto tun = [](std::string_view servers, std::string_view options) {
        return std::format(R"(
inbounds {{ tun "t0" {{ interface-name "tun9"; inet4-address "198.18.0.1/24"; }} }}
outbounds {{
    direct
    http-connect "edge" {{ server host="edge.test" port=18080; domain-resolver "boot"; }}
}}
dns {{
    servers {{ {} }}
    {}
    final "boot"
}}
routing {{ final "edge"; }}
)", servers, options);
    };
    constexpr auto servers = R"(udp "boot" host="192.0.2.1"; udp "other" host="192.0.2.2";)";
    constexpr auto reordered = R"(udp "other" host="192.0.2.2"; udp "boot" host="192.0.2.1";)";
    config::ReloadIdentities current;
    auto initial = config::parse_kdl(tun(servers, ""), &current);
    expect(initial.has_value(), initial ? "" : initial.error());
    std::optional<config::Config> running(std::move(*initial));
    TunLiveReload reloader;
    reloader.tun_live_identity = compact_reload_identity(current.tun_live);
    auto active_id = current.full;
    auto server = relay::Server::create();
    expect(bool(server), "create an inactive listener for publication checks");
    std::vector<Listener> listeners;
    listeners.push_back(make_listener(std::move(*server), running->inbounds.front()));
    cli::DnsMessageRuntime messages(logs);
    auto snapshots = std::make_shared<relay::RouteSnapshots>();
    std::optional<route_config::RouteFiles> files;
    std::optional<OutboundGroupHealth> health;
    std::shared_ptr<dns::ReverseCache> reverse;
    RemoteRulesetManager remote;
    auto check_restart = [&](std::string const& source, std::string_view reason) {
        config::ReloadIdentities ids;
        auto parsed = config::parse_kdl(source, &ids);
        expect(parsed.has_value(), parsed ? "" : parsed.error());
        expect(ids.tun_live == current.tun_live && ids.full != current.full, "DNS edit keeps TUN identity");
        auto outcome = preflight(*running, current, source, false);
        expect(!outcome.ok && outcome.restart_required && std::ranges::contains(outcome.restart_reasons, reason),
            "TUN preflight reports the matching restart reason");
        expect(!can_live_swap_non_tun(*running, *parsed, ids, current.tun_live, false),
            "listener rebuild is required to change the bound DNS state");
        ReloadFiles sources(remote, path.string());
        TunReloadRuntime runtime{listeners, running, messages, snapshots, files, health, active_id, logs, reverse, sources};
        auto published = reloader.apply(runtime, std::move(*parsed), ids);
        expect(!published && outcome.error == published.error(), "TUN publication and preflight agree");
        expect(!snapshots->load() && active_id == current.full &&
               running->tcp_proxy_outbounds.front().config.bootstrap_index == 0,
               "a rejected reload leaves the active configuration and routes intact");
    };
    check_restart(tun(reordered, ""), "outbound-bootstrap");
    check_restart(tun(servers, "optimistic-cache-seconds 15"), "dns-root");
    running->dns->optimistic_cache_seconds = 15;
    check_restart(tun(servers, "optimistic-cache-seconds 30"), "dns-root");
    running->dns->optimistic_cache_seconds = 0;
    auto ordinary = tun(servers, R"(rules { - domain="ordinary.test" to="other"; })");
    expect(preflight(*running, current, ordinary, false).ok, "ordinary DNS rule edits can use live TUN reload");
    auto many = tun(servers, "");
    for (int i = 0; i < 80; ++i)
        many.insert(many.find("    direct"), std::format("    selector \"branch-{}\" {{ member \"direct\"; }}\n", i));
    config::ReloadIdentities large_ids;
    auto large = config::parse_kdl(many, &large_ids);
    expect(large && large_ids.tun_live.size() > 4096, "large TUN identity");
    expect(preflight(*large, large_ids, many, false).ok &&
           preflight(*large, compact_reload_identities(large_ids), many, false).ok,
           "raw and compact active identities accept the same configuration");
#ifdef NEXUS_DNS_RESPONSE
    auto response = tun(servers, R"(rules {
        - domain="answer.test" action="evaluate" to="other" tag="answer"
        - domain="answer.test" match-response="answer" action="respond"
    })");
    check_restart(response, "dns-response-rules");
    auto installed = config::parse_kdl(response);
    expect(installed && dns_response_restart_reason(*installed, *installed).empty() &&
           dns_response_restart_reason(*installed, *running).empty(),
           "retaining or removing a DNS response program is supported");
#endif

    auto ss = [](std::string_view routing, std::string_view group = {}) {
        return std::format(R"(
inbounds {{ shadowsocks "ss" {{ listen "127.0.0.1:8388"; method "2022-blake3-aes-128-gcm"; key-file "/tmp/ss.key"; }} }}
outbounds {{ direct; {} }}
routing {{ {} final "direct"; }}
)", group, routing);
    };
    constexpr auto tcp_only = R"(rules udp=#false { - action="route" to="direct"; };)";
    constexpr auto with_udp = R"(rules udp=#true { - action="route" to="direct"; };)";
    constexpr auto automatic = R"(url-test "group" { member "direct"; probe-url "http://example.test"; };)";
    auto old = config::parse_kdl(ss(tcp_only), &current);
    expect(old && !uses_native_udp(*old), "Shadowsocks starts without UDP when disabled in routing");
#ifndef MCPP_FEATURE_SS2022
    // The small host can parse this document, but cannot activate this
    // listener. The network fixture exercises the enabled generation below.
    auto unavailable = preflight(*old, current, ss(with_udp), true);
    expect(!unavailable.ok && !unavailable.restart_required &&
           unavailable.error.contains("shadowsocks is not available in this build"),
           "missing inbound must be rejected during reload preflight");
    return;
#endif
    for (auto routing : {with_udp, ""}) {
        auto source = ss(routing);
        config::ReloadIdentities ids;
        auto next = config::parse_kdl(source, &ids);
        expect(next && uses_native_udp(*next) && ids.tun_live == current.tun_live,
            "routing alone can require a new UDP listener");
        expect(!can_live_swap_non_tun(*old, *next, ids, current.tun_live, false) &&
               preflight(*old, current, source, true).ok, "stage a listener generation to enable UDP");
    }
    auto active = config::parse_kdl(ss(tcp_only, automatic));
    expect(active && active_outbound_groups(*active, false).value_or(false), "TCP supports automatic groups");
    auto incompatible = preflight(*old, current, ss(with_udp, automatic), true);
    expect(!incompatible.ok && !incompatible.restart_required && incompatible.error.contains("automatic outbound groups"),
        "native UDP rejects automatic groups consistently at startup and reload");
    auto manual = ss(with_udp, R"(selector "group" { member "direct"; };)");
    expect(preflight(*old, current, manual, true).ok, "native UDP still supports manual group configuration");
    auto mixed = [](std::string source) {
        source.insert(source.find("shadowsocks"), R"(tun "t0" { inet4-address "198.18.0.1/24"; }; )");
        return source;
    };
    auto before = config::parse_kdl(mixed(ss(tcp_only, automatic)), &current);
    expect(before.has_value(), before ? "" : before.error());
    auto invalid = preflight(*before, current, mixed(ss(with_udp, automatic)), false);
    expect(!invalid.ok && !invalid.restart_required && invalid.error == incompatible.error,
        "restarting a routed TUN cannot make an automatic group compatible with native UDP");
}
