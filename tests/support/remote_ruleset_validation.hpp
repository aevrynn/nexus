#pragma once

auto test_r6_p1_2_remote_ruleset_sha256() -> void {
    std::string h1(64, 'a'), h2(64, 'b'), h1_upper(64, 'A');
    auto build_kdl = [](std::string_view r1_extra, std::string_view r2_url, std::string_view r2_extra, bool in_dns) {
        std::string dns_rs = in_dns
            ? std::format("rulesets {{ d1 url=\"{}\" format=\"kdl\" http-client=\"c1\"{}; }}\n    rules {{ - rule-set=\"d1\" to=\"sys\"; }}", r2_url, r2_extra)
            : std::string{};
        std::string route_rs2 = !in_dns
            ? std::format("        r2 url=\"{}\" format=\"kdl\" http-client=\"c1\"{}", r2_url, r2_extra)
            : std::string{};
        std::string route_rule2 = !in_dns ? "- rule-set=\"r2\" to=\"direct\";" : "";
        return std::format(R"kdl(
inbounds {{ inbound "s" type="socks5" {{ listen "127.0.0.1:1080"; authentication "none"; }} }}
outbounds {{ direct; }}
dns {{
    servers {{ local "sys"; }}
    {}
    final "sys"
}}
http-clients {{ c1 {{ outbound "direct"; domain-resolver "sys"; ca-file "/tmp/ca.pem"; }} }}
routing {{
    rulesets {{
        r1 url="https://rules.test/shared.kdl" format="kdl" http-client="c1"{}
{}
    }}
    rules sniff-timeout-ms=300 unknown="skip" {{ - rule-set="r1" to="direct"; {} }}
    final "direct"
}}
)kdl", dns_rs, r1_extra, route_rs2, route_rule2);
    };
    auto c1 = config::parse_kdl(build_kdl("", "https://rules.test/shared.kdl", " sha256=\"" + h1 + "\"", true));
    check(!c1 && c1.error().contains("conflicting sha256"), "R6 P1-2 rejects unpinned route + pinned DNS same URL");
    auto c2 = config::parse_kdl(build_kdl(" sha256=\"" + h1 + "\"", "https://rules.test/shared.kdl", " sha256=\"" + h2 + "\"", false));
    check(!c2 && c2.error().contains("conflicting sha256"), "R6 P1-2 rejects differing sha256 on same URL");
    auto c3 = config::parse_kdl(build_kdl(" sha256=\"" + h1 + "\"", "https://RULES.TEST:443/shared.kdl", "", true));
    check(!c3 && c3.error().contains("conflicting sha256"), "R6 P1-2 normalizes URL host/port for sha256 conflict");
    auto c4 = config::parse_kdl(build_kdl(" sha256=\"" + h1 + "\"", "https://rules.test/shared.kdl", " sha256=\"" + h1_upper + "\"", true));
    check(bool(c4), c4 ? "R6 P1-2 identical sha256 case-insensitive ok" : c4.error());

    std::string const body = "rule type=\"domain\" value=\"a.test\"\n";
    std::string const good_sha = sha256_hex(body), bad_sha(64, 'f');
    auto base = config::parse_kdl(build_kdl("", "https://rules.test/other.kdl", "", true));
    check(bool(base), base ? "base remote config ok" : base.error());
    if (!base) return;
    {
        auto& direct = base->http_clients.front();
        base->tcp_proxy_outbounds.emplace_back().name = "unused";
        auto slim = cli::http_fetch_config(*base, std::vector(1, direct));
        check(slim.proxy_count() == 0 && slim.inbounds.empty() && slim.route_sets.empty() &&
              !slim.ordered_tcp && slim.dns && slim.dns->rules.empty() &&
              slim.dns->servers.size() == base->dns->servers.size() &&
              cli::http_client_signature(slim, "c1") == cli::http_client_signature(*base, "c1"),
              "direct rule fetch retains upstream and client settings without forwarding tables");
        direct.outbound_index = 2;
        auto proxied = cli::http_fetch_config(*base, std::vector(1, direct));
        check(proxied.proxy_count() == 1 && proxied.dns && proxied.dns->rules.size() == base->dns->rules.size() &&
              proxied.tcp_proxy_outbounds.front().name == "unused", "proxy fetch preserves physical slots and bootstrap policy");
        direct.outbound_index = 0;
        base->tcp_proxy_outbounds.clear();
    }
    {
        auto prog = *base;
        prog.ordered_tcp = config::OrderedTcpConfig{.sniff_timeout_ms = 100, .skip_unknown = true, .udp = true};
        config::BlockRules unpinned{.format = config::RuleFormat::kdl, .url = "https://rules.test/shared.kdl", .http_client = "c1"};
        config::BlockRules pinned = unpinned;
        pinned.sha256 = bad_sha;
        prog.route_sets = {{"r1", unpinned}, {"r2", pinned}};
        prog.ordered_tcp->rules.push_back({.set_index = 0, .action = config::OrderedTcpAction::route, .domain = config::OrderedTcpDomain::explicit_target, .outbound = 0, .outbound_name = "direct"});
        prog.ordered_tcp->rules.push_back({.set_index = 1, .action = config::OrderedTcpAction::route, .domain = config::OrderedTcpDomain::explicit_target, .outbound = 0, .outbound_name = "direct"});
        route_config::RuleFileInput in("/tmp/r6.kdl");
        in.seed("https://rules.test/shared.kdl", body);
        auto loaded = route_config::load_route_files(prog, in);
        check(!loaded && loaded.error().contains("SHA-256"), "R6 P1-2 load_route_files verifies per-ref sha256");
        cli::run_detail::RemoteRulesetManager mgr;
        auto fi = mgr.fetch_initial(prog, in);
        check(!fi && fi.error().contains("conflicting sha256"), "R6 P1-2 RemoteRulesetManager rejects conflicting sha256");
        prog.route_sets[1].file.sha256 = good_sha;
        check(route_config::load_route_files(prog, in).has_value(), "R6 P1-2 matching sha256 passes load_route_files");
    }
    {
        auto prog = *base;
        prog.dns->rule_files[0].file.url = "https://rules.test/shared.kdl";
        prog.dns->rule_files[0].file.sha256 = bad_sha;
        route_config::RuleFileInput in("/tmp/r6.kdl");
        in.seed("https://rules.test/shared.kdl", body);
        auto loaded = route_config::load_dns_rules(*prog.dns, in);
        check(!loaded && loaded.error().contains("SHA-256"), "R6 P1-2 load_dns_rules rejects mismatched sha256");
        prog.dns->rule_files[0].file.sha256 = good_sha;
        check(route_config::load_dns_rules(*prog.dns, in).has_value(), "R6 P1-2 load_dns_rules accepts matching sha256");
    }
}

auto test_shared_remote_nxmm() -> void {
    auto encoded = rules::compile_nxmm({.rules = {
        {"domain", "shared.test"}, {"ip-cidr", "192.0.2.0/24"},
        {"and", {}, {{"ip-cidr", "198.51.100.0/24"}, {"query-type", "1"}}}
    }});
    check(bool(encoded), "compile shared remote NXMM");
    if (!encoded) return;
    auto body = std::make_shared<std::string const>(std::move(*encoded));
    config::BlockRules spec{.format = config::RuleFormat::nxmm, .url = "https://rules.test/shared.nxmm",
        .sha256 = sha256_hex(*body)};
    config::Config cfg{};
    cfg.route_sets.push_back({"shared", spec});
    cfg.ordered_tcp.emplace().rules.push_back({.set_index = 0, .action = config::OrderedTcpAction::route,
        .domain = config::OrderedTcpDomain::explicit_target});
    config::DnsRouting dns{};
    dns.unified_cache_root = "test";
    dns.rules.resize(2);
    dns.rules[0].has_rule_set = dns.rules[1].has_rule_set = true;
    dns.rules[1].ip_match_ptr = true;
    dns.rule_files.push_back({{0}, spec});
    dns.rule_files[0].file.ip_cidr_match_source = true;
    dns.rule_files.push_back({{1}, spec});
    route_config::RuleFileInput input("config.kdl");
    input.seed_shared(spec.url, body);
    check(!input.open_remote_nxmm(spec.url, body->size() - 1), "remote NXMM cold open checks byte limit");
    check(!rules::MmapMatcher::from_shared_bytes(body, body->size(), 1), "remote NXMM checks header count");
    auto loaded = route_config::load_dns_rules(dns, input);
    check(bool(loaded), loaded ? "bind DNS in both directions" : loaded.error());
    if (!loaded) return;
    auto digest = state::fingerprint(std::as_bytes(std::span(*body)));
    std::string fp(reinterpret_cast<char const*>(digest.data()), digest.size());
    check(dns.cache_rule_fingerprints == fp + fp, "DNS fingerprints original bytes for each binding");
    auto const& source = dns.rules[0].rule_set;
    auto const& dest = dns.rules[1].rule_set;
    check(source.matcher && dest.matcher && source.needs_source && !source.needs_destination_ip &&
        !dest.needs_source && dest.needs_destination_ip,
        "remote table keeps independent DNS source and PTR bindings");
    if (!source.matcher || !dest.matcher) return;
    auto source_match = source.matcher->match_truth_mapped({.ip = "203.0.113.1", .source_ip = "198.51.100.1", .query_type = 1});
    auto dest_match = dest.matcher->match_truth_mapped({.ip = "203.0.113.1", .source_ip = "198.51.100.1", .query_type = 1});
    check(source_match && *source_match == rules::Matcher::Truth::yes && dest_match && *dest_match == rules::Matcher::Truth::unknown,
        "nested CIDR conversion respects direction and missing domain");
    auto routes = route_config::load_route_files(cfg, input);
    auto cached = input.open_remote_nxmm(spec.url, body->size());
    check(routes && routes->ordered.size() == 1 && cached && routes->ordered.front().mmap == *cached &&
        (*cached)->bytes().data() == body->data(), "DNS and routing share the validated remote NXMM backing");
    if (!routes || routes->ordered.empty() || !routes->ordered.front().mmap || !cached) return;
    check(!input.open_remote_nxmm(spec.url, body->size() - 1), "remote NXMM cache hit checks tighter byte limit");
    dns.rule_files[1].file.sha256[0] = spec.sha256[0] == '0' ? '1' : '0';
    cfg.route_sets[0].file.sha256 = dns.rule_files[1].file.sha256;
    auto bad_dns = route_config::load_dns_rules(dns, input);
    auto bad_route = route_config::load_route_files(cfg, input);
    check(!bad_dns && bad_dns.error().contains("SHA-256") && !bad_route && bad_route.error().contains("SHA-256"),
        "cached NXMM still checks each DNS and route pin");
    auto corrupt = *body;
    corrupt.back() ^= 1;
    input.seed(spec.url, std::move(corrupt));
    check(!input.open_remote_nxmm(spec.url), "a replacement cannot inherit the previous structural check");
    auto replacement = rules::compile_nxmm({.rules = {{"domain", "next.test"}}});
    if (!replacement) { check(false, "compile replacement NXMM"); return; }
    input.seed_shared(spec.url, std::make_shared<std::string const>(std::move(*replacement)));
    auto current = input.open_remote_nxmm(spec.url);
    check(current && (*current)->match_domain("next.test") && !(*current)->match_domain("shared.test"),
        "new seed is validated after a corrupt replacement");
    cached->reset();
    body.reset();
    check(routes->ordered.front().mmap->match_domain("shared.test"),
        "installed route retains its remote body after reseeding");
}
