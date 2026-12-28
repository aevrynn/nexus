// Wave 2 Phase 1 unit tests: ParsedDocument v2 parsers & Canonical 5-Tier Subscription Matcher + Reconciliation.
#if !defined(_WIN32)
#include <unistd.h>
#endif

import std;
import config;
import glaze;
import provider;
import provider.workspace_compose;

namespace {
    int g_failures = 0;

    auto check(bool ok, std::string_view msg) -> void {
        if (!ok) {
            ++g_failures;
            std::cerr << "FAIL: " << msg << '\n';
        }
    }

    struct TempDir {
        std::filesystem::path path;
        explicit TempDir(std::string_view stem) {
#if !defined(_WIN32)
            auto pid = static_cast<std::uint64_t>(::getpid());
#else
            auto pid = std::uint64_t{0};
#endif
            auto tick = static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
            path = std::filesystem::temp_directory_path() / std::format("{}-{}-{}", stem, pid, tick);
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
            std::filesystem::create_directories(path);
        }
        ~TempDir() {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    };

    auto parse_ws(std::string_view json) -> provider::Workspace {
        provider::Workspace ws{};
        auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(ws, json);
        check(!err, "workspace JSON parses into Workspace v2");
        return ws;
    }

    auto find_ob(provider::Workspace const& ws, std::string_view id) -> provider::WorkspaceOutbound const* {
        for (auto const& o : ws.outbounds) if (o.id == id) return &o;
        return nullptr;
    }

    auto find_grp(provider::Workspace const& ws, std::string_view id) -> provider::WorkspaceGroup const* {
        for (auto const& g : ws.groups) if (g.id == id) return &g;
        return nullptr;
    }

    auto test_parsed_document_v2_clash_utf8_rulesets_rules(TempDir const& tmp) -> void {
        constexpr std::string_view clash_yaml = R"yaml(
proxies:
  - name: "🇭🇰 香港 IPLC 01"
    type: vless
    server: hk1.example.test
    port: 443
    uuid: "11111111-2222-3333-4444-555555555555"
    tls: true
    servername: hk1.example.test
  - name: "🇯🇵 東京 02"
    type: trojan
    server: jp2.example.test
    port: 443
    password: "pw2"
    sni: jp2.example.test
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies:
      - "🇭🇰 香港 IPLC 01"
      - "🇯🇵 東京 02"
      - DIRECT
rule-providers:
  cn-domains:
    type: http
    behavior: domain
    format: mrs
    url: "https://rules.example.test/cn.mrs"
    interval: 86400
  local-lan:
    type: file
    behavior: ipcidr
    format: text
    path: "/etc/nexus/lan.txt"
rules:
  - "GEOIP,PRIVATE,DIRECT"
  - "GEOIP,CN,DIRECT"
  - "GEOSITE,cn,DIRECT"
  - "DOMAIN-REGEX,^ads\\d{1,3}\\.example\\.com$,REJECT"
  - "RULE-SET,cn-domains,🚀 节点选择"
  - "MATCH,REJECT"
)yaml";
        auto doc = provider::parse_subscription(clash_yaml, provider::ProviderFormat::clash_yaml);
        check(doc.has_value(), doc ? "Clash YAML v2 parsed" : "Clash YAML parse failed: " + doc.error());
        if (!doc) return;

        check(doc->proxies.size() == 2, "Clash parsed 2 proxies");
        check(doc->proxies[0].display_name == "🇭🇰 香港 IPLC 01", "Clash preserves raw UTF-8 proxy display_name #1");
        check(doc->proxies[1].display_name == "🇯🇵 東京 02", "Clash preserves raw UTF-8 proxy display_name #2");
        check(doc->groups.size() == 1 && doc->groups[0].display_name == "🚀 节点选择",
              "Clash preserves raw UTF-8 group display_name");
        check(doc->groups[0].members.size() == 3 && doc->groups[0].members[0] == "🇭🇰 香港 IPLC 01",
              "Clash preserves raw UTF-8 group member references");

        check(doc->rule_sets.size() == 2, "Clash parses rule-providers into ParsedDocument::rule_sets");
        bool saw_cn = false, saw_lan = false;
        for (auto const& rs : doc->rule_sets) {
            if (rs.tag == "cn-domains") {
                saw_cn = (rs.source_type == "remote" && rs.url == "https://rules.example.test/cn.mrs" &&
                          rs.format == "mrs" && rs.update_interval_ms == 86400000);
            } else if (rs.tag == "local-lan") {
                saw_lan = (rs.source_type == "local" && rs.path == "/etc/nexus/lan.txt");
            }
        }
        check(saw_cn && saw_lan, "Clash rule-providers fields (remote+local) parsed accurately");

        check(doc->rules.size() == 5, "Clash parsed 5 explicit rules (+ MATCH -> default_outbound)");
        check(doc->rules[0].kind == "geoip" && doc->rules[0].value == "private" && doc->rules[0].target == "direct",
              "Clash GEOIP,PRIVATE parsed");
        check(doc->rules[1].kind == "geoip" && doc->rules[1].value == "cn" && doc->rules[1].target == "direct",
              "Clash GEOIP,CN parsed");
        check(doc->rules[2].kind == "geosite" && doc->rules[2].value == "cn" && doc->rules[2].target == "direct",
              "Clash GEOSITE,cn parsed");
        check(doc->rules[3].kind == "domain-regex" && doc->rules[3].value == "^ads\\d{1,3}\\.example\\.com$" &&
              doc->rules[3].target == "block",
              "Clash DOMAIN-REGEX with comma quantifier parsed and REJECT -> block");
        check(doc->rules[4].kind == "rule-set" && doc->rules[4].value == "cn-domains" &&
              doc->rules[4].target_raw == "🚀 节点选择",
              "Clash RULE-SET preserves raw UTF-8 group target");
        check(doc->default_outbound == "block" && doc->default_outbound_raw == "block",
              "Clash MATCH,REJECT mapped to default_outbound='block' (not 'REJECT')");

        provider::ConvertOptions opts{};
        opts.secrets_dir = (tmp.path / "clash-sec").string();
        auto kdl = provider::convert_config_to_kdl(clash_yaml, opts);
        check(kdl.has_value(), kdl ? "Clash v2 converts to KDL" : "Clash convert failed: " + kdl.error());
        if (kdl) {
            check(kdl->first.contains("display-name \"🇭🇰 香港 IPLC 01\""), "KDL emits UTF-8 display-name for proxy");
            check(kdl->first.contains("display-name \"🚀 节点选择\""), "KDL emits UTF-8 display-name for group");
            check(kdl->first.contains("ip-is-private #true"), "KDL emits ip-is-private for GEOIP,PRIVATE");
            check(kdl->first.contains("domain-regex \"^ads\\\\d{1,3}\\\\.example\\\\.com$\""), "KDL emits domain-regex");
            check(kdl->first.contains("action=\"reject\""), "KDL emits catch-all reject for MATCH,REJECT");
            auto parsed = config::parse_kdl(kdl->first);
            check(parsed.has_value(), parsed ? "Converted Clash KDL passes config::parse_kdl" : "parse_kdl failed: " + parsed.error());
            if (parsed) {
                bool has_utf8_disp = false;
                for (auto const& [k, v] : parsed->outbound_display_names)
                    if (v == "🇭🇰 香港 IPLC 01") has_utf8_disp = true;
                check(has_utf8_disp, "config::parse_kdl populates outbound_display_names with UTF-8 display-name");
            }
        }
    }

    auto test_parsed_document_v2_singbox_sip008_uri(TempDir const& tmp) -> void {
        constexpr std::string_view sb_json = R"json({
          "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "vless", "tag": "🇸🇬 新加坡 01", "server": "sg1.example.test", "server_port": 443,
             "uuid": "11111111-2222-3333-4444-555555555555", "tls": {"enabled": true, "server_name": "sg1.example.test"}},
            {"type": "shadowsocks", "tag": "ss-mux", "server": "ss.example.test", "server_port": 8388,
             "method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA==",
             "multiplex": {"enabled": true, "protocol": "h2mux", "max_connections": 4, "min_streams": 8, "padding": true, "only_tcp": true}},
            {"type": "selector", "tag": "🎯 手动选择", "outbounds": ["🇸🇬 新加坡 01", "ss-mux", "direct"],
             "default": "🇸🇬 新加坡 01", "interrupt_exist_connections": true}
          ],
          "http_clients": [
            {"tag": "ruleset-http", "detour": "direct"}
          ],
          "route": {
            "rule_set": [
              {"tag": "geoip-cn", "type": "remote", "format": "binary",
               "url": "https://rules.example.test/geoip-cn.srs", "http_client": "ruleset-http", "update_interval": "1d"},
              {"tag": "local-srs", "type": "local", "format": "binary", "path": "/tmp/local.srs"}
            ],
            "rules": [
              {"domain_suffix": ["a.test", "b.test"], "port": [443, 8443], "network": "tcp", "outbound": "🎯 手动选择"},
              {"invert": true, "ip_is_private": true, "port": 80, "action": "reject"},
              {"type": "logical", "mode": "and", "rules": [{"protocol": "tls"}, {"domain_keyword": "video"}], "outbound": "direct"}
            ],
            "final": "🎯 手动选择"
          }
        })json";
        auto doc = provider::parse_subscription(sb_json, provider::ProviderFormat::singbox_json);
        check(doc.has_value(), doc ? "Sing-Box v2 parsed" : "Sing-Box parse failed: " + doc.error());
        if (!doc) return;
        check(doc->proxies.size() == 2 && doc->proxies[0].display_name == "🇸🇬 新加坡 01",
              "Sing-Box preserves raw UTF-8 proxy display_name");
        check(doc->proxies[1].protocol == provider::ProxyProtocol::shadowsocks && doc->proxies[1].mux_enabled &&
              doc->proxies[1].mux_protocol == "h2mux" && doc->proxies[1].mux_max_connections == 4 &&
              doc->proxies[1].mux_min_streams == 8 && doc->proxies[1].mux_padding && doc->proxies[1].mux_only_tcp,
              "Sing-Box shadowsocks outbound parses multiplex block (no early return)");
        check(doc->groups.size() == 1 && doc->groups[0].display_name == "🎯 手动选择" &&
              doc->groups[0].selected == "🇸🇬 新加坡 01" && doc->groups[0].interrupt_exist_connections,
              "Sing-Box preserves UTF-8 group display_name, default->selected, interrupt_exist_connections");
        check(doc->rule_sets.size() == 2 && doc->rule_sets[0].tag == "geoip-cn" &&
              doc->rule_sets[0].update_interval_ms == 86400000 && doc->rule_sets[0].http_client == "ruleset-http" &&
              doc->rule_sets[1].source_type == "local",
              "Sing-Box route.rule_set parsed into ParsedDocument::rule_sets");
        // Compound multi-field AND rules must NOT split into multiple OR rules!
        check(doc->rules.size() == 3, "Sing-Box preserves 3 compound rules instead of splitting into OR rules");
        check(doc->rules[0].predicates.size() == 3 && !doc->rules[0].invert,
              "Sing-Box rule #0 preserves all 3 AND predicates (domain_suffix + port + network)");
        check(doc->rules[1].invert && doc->rules[1].predicates.size() == 2 && doc->rules[1].action == "reject",
              "Sing-Box rule #1 preserves invert + ip_is_private + port + reject action");
        check(doc->rules[2].predicates.size() == 2 && doc->rules[2].target == "direct",
              "Sing-Box rule #2 preserves logical AND sub-rules");

        provider::ConvertOptions opts{};
        opts.secrets_dir = (tmp.path / "sb-sec").string();
        auto kdl = provider::convert_config_to_kdl(sb_json, opts);
        check(kdl.has_value(), kdl ? "Sing-Box v2 converts to KDL" : "Sing-Box convert failed: " + kdl.error());
        if (kdl) {
            check(kdl->first.contains("display-name \"🇸🇬 新加坡 01\""), "Sing-Box KDL emits UTF-8 display-name");
            check(kdl->first.contains("and {"), "Sing-Box KDL emits compound and { ... } block");
            check(kdl->first.contains("not {"), "Sing-Box KDL emits inverted not { ... } block");
            auto parsed = config::parse_kdl(kdl->first);
            check(parsed.has_value(), parsed ? "Sing-Box KDL passes config::parse_kdl" : "parse_kdl failed: " + parsed.error());
        }

        // SIP008 UTF-8 remarks
        constexpr std::string_view sip008 = R"json({"version":1,"servers":[
          {"id":"s1","remarks":"🇹🇼 台湾节点","server":"tw.example.test","server_port":8388,"password":"pw","method":"aes-256-gcm"}
        ]})json";
        auto sip = provider::parse_subscription(sip008, provider::ProviderFormat::sip008_json);
        check(sip.has_value() && sip->proxies.size() == 1 && sip->proxies[0].display_name == "🇹🇼 台湾节点",
              "SIP008 preserves raw UTF-8 remarks as display_name");

        constexpr std::string_view hy2 = R"yaml(
proxies:
  - {name: "Hopping", type: hysteria2, server: hop.test, ports: "443,10000-20000,30000-40000,50000-60000", password: "pw"}
)yaml";
        auto hopping = provider::parse_subscription(hy2, provider::ProviderFormat::clash_yaml);
        check(hopping && hopping->proxies.size() == 1 && hopping->proxies[0].port == 443 &&
              hopping->proxies[0].hy2_ports == "443,10000-20000,30000-40000,50000-60000",
              "Clash Hysteria2 derives the initial port while preserving the full hopping list");

        // URI percent-decoded UTF-8 fragment
        auto u = provider::parse_share_uri(
            "vless://11111111-2222-3333-4444-555555555555@hk.example.test:443?security=tls&sni=hk.example.test#%F0%9F%87%AD%F0%9F%87%B0%20%E9%A6%99%E6%B8%AF");
        check(u.has_value() && u->display_name == "🇭🇰 香港", "URI parser preserves raw UTF-8 display_name from fragment");
    }

    auto test_canonical_5tier_matcher_and_fail_closed() -> void {
        // Seed a Workspace v2 with 5 nodes for Tiers 1..5 plus 2 ambiguous nodes for Tier 4/5 uniqueness tests.
        provider::Workspace ws{};
        ws.schema_version = 2;
        ws.subscriptions.push_back({.id = "sub1", .name = "Sub1", .kind = "node_list", .url = "https://sub.test/1"});
        auto add_node = [&](std::string id, std::string tag, std::string name, std::string proto,
                            std::string srv, std::uint16_t port, std::string pw, std::string sni, bool pinned = false) {
            provider::WorkspaceOutbound o{};
            o.id = id; o.tag = tag; o.name = name; o.subscription_id = "sub1"; o.kind = "protocol"; o.pinned = pinned;
            o.node.protocol = proto; o.node.server = srv; o.node.port = port; o.node.password = pw;
            o.node.tls.enabled = true; o.node.tls.sni = sni;
            ws.outbounds.push_back(std::move(o));
        };
        add_node("ob_t1", "tag_t1", "Exact-T1", "vless", "t1.test", 443, "11111111-1111-1111-1111-111111111111", "sni1.test", true);
        add_node("ob_t2", "tag_t2", "Old-T2", "vless", "t2.test", 443, "22222222-2222-2222-2222-222222222222", "sni2.test");
        add_node("ob_t3", "tag_t3", "SameName-T3", "trojan", "t3.test", 443, "old-pw", "sni3.test");
        add_node("ob_t4", "tag_t4", "Old-T4", "trojan", "t4.test", 443, "pw4", "old4.test");
        add_node("ob_t5", "tag_t5", "Unique-T5", "trojan", "old5.test", 443, "pw5", "old5.test");
        add_node("ob_dupA", "tag_dupA", "DupName", "trojan", "dupA.test", 443, "pwA", "dupA.test");
        add_node("ob_dupB", "tag_dupB", "DupName", "trojan", "dupB.test", 443, "pwB", "dupB.test");

        auto ws_json = glaze::write_json(ws);
        check(ws_json.has_value(), "seed workspace serialized");

        // 1. Fail-closed: parse error -> rejected
        auto r_err = provider::refresh_workspace_subscription(*ws_json, "not valid json {{{",
                                                              {.subscription_id = "sub1", .format = provider::ProviderFormat::singbox_json});
        check(!r_err.ok && !r_err.errors.empty(), "fail-closed: parse error rejects refresh");

        // 2. Fail-closed: 0 valid nodes -> rejected
        auto r_empty = provider::refresh_workspace_subscription(*ws_json, "# only comments\n\n",
                                                                {.subscription_id = "sub1", .format = provider::ProviderFormat::uri_list});
        check(!r_empty.ok && !r_empty.errors.empty(), "fail-closed: 0 valid nodes rejects refresh");

        // 3. Multi-pass 5-tier match + no-steal + strict 1:1 uniqueness on Tiers 4 & 5:
        // - Tier 1: Exact-T1 matches full transport+cred+name
        // - Tier 2: ob_t2 renamed "🇭🇰 T2 Renamed"; decoy named "Old-T2" on brandnew server MUST NOT steal ob_t2!
        // - Tier 3: ob_t3 rotates password keeping (endpoint, transport, name)
        // - Tier 4: ob_t4 renamed + rotates password keeping unique (proto, server, port)
        // - Tier 5: ob_t5 migrates server IP+port keeping unique (proto, name)
        // - Ambiguous DupName on brand-new server MUST NOT match ob_dupA or ob_dupB on Tier 5!
        constexpr std::string_view payload = R"yaml(
proxies:
  - {name: "Old-T2", type: vless, server: brandnew.test, port: 443, uuid: "99999999-9999-9999-9999-999999999999", tls: true, servername: brandnew.test}
  - {name: "Exact-T1", type: vless, server: t1.test, port: 443, uuid: "11111111-1111-1111-1111-111111111111", tls: true, servername: sni1.test}
  - {name: "🇭🇰 T2 Renamed", type: vless, server: t2.test, port: 443, uuid: "22222222-2222-2222-2222-222222222222", tls: true, servername: sni2.test}
  - {name: "SameName-T3", type: trojan, server: t3.test, port: 443, password: "rotated-pw", sni: sni3.test}
  - {name: "Renamed-T4", type: trojan, server: t4.test, port: 443, password: "rotated-pw4", sni: new4.test}
  - {name: "Unique-T5", type: trojan, server: migrated5.test, port: 8443, password: "pw5", sni: migrated5.test}
  - {name: "DupName", type: trojan, server: dupNew.test, port: 443, password: "pwN", sni: dupNew.test}
)yaml";
        auto res = provider::refresh_workspace_subscription(*ws_json, payload,
                                                            {.subscription_id = "sub1", .format = provider::ProviderFormat::clash_yaml, .now_ms = 123456});
        check(res.ok, res.ok ? "5-tier refresh ok" : "5-tier refresh failed: " + (res.errors.empty() ? "" : res.errors[0]));
        if (!res.ok) return;
        check(res.matched_nodes == 5 && res.added_nodes == 2 && res.removed_nodes == 2,
              std::format("expected matched=5 added=2 removed=2, got {}/{}/{}", res.matched_nodes, res.added_nodes, res.removed_nodes));
        auto ws2 = parse_ws(res.workspace_json);
        auto const* t1 = find_ob(ws2, "ob_t1");
        auto const* t2 = find_ob(ws2, "ob_t2");
        auto const* t3 = find_ob(ws2, "ob_t3");
        auto const* t4 = find_ob(ws2, "ob_t4");
        auto const* t5 = find_ob(ws2, "ob_t5");
        check(t1 && t1->tag == "tag_t1" && t1->pinned && t1->node.server == "t1.test",
              "Tier 1 preserved id, immutable tag, and pinned");
        check(t2 && t2->tag == "tag_t2" && t2->name == "🇭🇰 T2 Renamed" && t2->node.server == "t2.test",
              "Tier 2 preserved id/tag across rename and resisted no-steal from decoy Old-T2");
        check(t3 && t3->tag == "tag_t3" && t3->node.password == "rotated-pw", "Tier 3 preserved id/tag across password rotation");
        check(t4 && t4->tag == "tag_t4" && t4->name == "Renamed-T4" && t4->node.password == "rotated-pw4",
              "Tier 4 preserved id/tag via unique endpoint");
        check(t5 && t5->tag == "tag_t5" && t5->node.server == "migrated5.test" && t5->node.port == 8443,
              "Tier 5 preserved id/tag via unique (protocol, name) across server migration");
        check(!find_ob(ws2, "ob_dupA") && !find_ob(ws2, "ob_dupB"),
              "Ambiguous DupName must NOT match ob_dupA or ob_dupB on Tier 4/5");
        check(ws2.subscriptions[0].updated_at_ms == 123456, "subscription updated_at_ms recorded");

        constexpr std::string_view old_sub = R"({"schema_version":2,"subscriptions":[{
          "id":"sub1","name":"Plan","auto_update_minutes":60,
          "usage":{"total_bytes":4096,"profile_title":"Plan","web_page_url":"https://a.test","support_url":"tg://help"}
        }]})";
        auto refreshed = provider::refresh_workspace_subscription(old_sub, payload,
            {.subscription_id = "sub1", .format = provider::ProviderFormat::clash_yaml});
        check(refreshed.ok && !refreshed.workspace_json.contains("auto_update_minutes") &&
              !refreshed.workspace_json.contains("web_page_url") && !refreshed.workspace_json.contains("support_url"),
              "subscription refresh drops obsolete metadata");
        if (refreshed.ok) {
            auto saved = parse_ws(refreshed.workspace_json);
            check(saved.subscriptions.size() == 1 && saved.subscriptions[0].usage.total_bytes == 4096 &&
                  saved.subscriptions[0].usage.profile_title == "Plan", "subscription refresh retains quota and title");
        }

        // Duplicate credential keys consume the old IDs in order. A unique old
        // endpoint with two new candidates must not be assigned to either one.
        ws.outbounds.clear();
        add_node("ob_a", "tag_a", "First", "trojan", "SAME.test", 65535, "pw", "SNI.test");
        add_node("ob_b", "tag_b", "Second", "trojan", "same.test", 65535, "pw", "sni.test");
        add_node("ob_c", "tag_c", "Unique", "trojan", "many.test", 443, "old", "many.test");
        constexpr std::string_view duplicates = R"yaml(
proxies:
  - {name: "Renamed A", type: trojan, server: same.test, port: 65535, password: "pw", sni: sni.test}
  - {name: "Renamed B", type: trojan, server: same.test, port: 65535, password: "pw", sni: sni.test}
  - {name: "Candidate A", type: trojan, server: many.test, port: 443, password: "new-a", sni: many.test}
  - {name: "Candidate B", type: trojan, server: many.test, port: 443, password: "new-b", sni: many.test}
)yaml";
        auto duplicate_seed = glaze::write_json(ws);
        check(duplicate_seed.has_value(), "duplicate credential workspace serialized");
        if (!duplicate_seed) return;
        auto dup = provider::refresh_workspace_subscription(*duplicate_seed, duplicates,
            {.subscription_id = "sub1", .format = provider::ProviderFormat::clash_yaml});
        check(dup.ok && dup.matched_nodes == 2 && dup.added_nodes == 2 && dup.removed_nodes == 1,
              "duplicate credential match and ambiguous endpoint counts");
        if (!dup.ok) return;
        auto updated = parse_ws(dup.workspace_json);
        auto const* a = find_ob(updated, "ob_a");
        auto const* b = find_ob(updated, "ob_b");
        check(a && b && a->name == "Renamed A" && b->name == "Renamed B",
              "Tier 2 consumes duplicate credentials in order after ASCII case folding");
        check(!find_ob(updated, "ob_c"), "Tier 4 requires uniqueness on the incoming side");
    }

    auto test_full_config_group_match_and_dangling_ref_policy() -> void {
        provider::Workspace ws{};
        ws.schema_version = 2;
        ws.subscriptions.push_back({.id = "sub_full", .name = "Full", .kind = "full_config", .full_config_mode = "imported_graph"});
        // Also add a manual node + manual groups + chained nodes + routing schemes to test dangling-reference policy.
        provider::WorkspaceOutbound ob_keep{};
        ob_keep.id = "ob_keep"; ob_keep.tag = "ob_keep"; ob_keep.name = "Keep"; ob_keep.subscription_id = "sub_full";
        ob_keep.node = {.protocol = "trojan", .server = "keep.test", .port = 443, .password = "k", .tls = {.enabled = true, .sni = "keep.test"}};
        provider::WorkspaceOutbound ob_del{};
        ob_del.id = "ob_del"; ob_del.tag = "ob_del"; ob_del.name = "ToDelete"; ob_del.subscription_id = "sub_full";
        ob_del.node = {.protocol = "trojan", .server = "del.test", .port = 443, .password = "d", .tls = {.enabled = true, .sni = "del.test"}};
        provider::WorkspaceOutbound ob_chain1{};
        ob_chain1.id = "ob_c1"; ob_chain1.tag = "ob_c1"; ob_chain1.name = "Chain1"; ob_chain1.detour_target = "ob_del";
        ob_chain1.node = {.protocol = "trojan", .server = "c1.test", .port = 443, .password = "c1", .tls = {.enabled = true, .sni = "c1.test"}};
        provider::WorkspaceOutbound ob_chain2{};
        ob_chain2.id = "ob_c2"; ob_chain2.tag = "ob_c2"; ob_chain2.name = "Chain2"; ob_chain2.detour_target = "ob_c1";
        ob_chain2.node = {.protocol = "trojan", .server = "c2.test", .port = 443, .password = "c2", .tls = {.enabled = true, .sni = "c2.test"}};
        ws.outbounds = {ob_keep, ob_del, ob_chain1, ob_chain2};

        ws.groups.push_back({.id = "grp_proxy", .tag = "proxy", .name = "Proxy", .mode = "selector",
                             .filters = {{.subscription_id = "*"}}});
        // full_config group with user-selected target
        ws.groups.push_back({.id = "grp_fc_sel", .tag = "grp_fc_sel", .name = "Select", .source_name = "🚀 Select",
                             .mode = "selector", .subscription_id = "sub_full",
                             .static_members = {"ob_keep", "ob_del"}, .selected_target = "ob_keep"});
        // Manual group whose selected_target will be deleted -> must advance to ob_keep
        ws.groups.push_back({.id = "grp_adv", .tag = "grp_adv", .name = "Adv", .mode = "selector",
                             .static_members = {"ob_del", "ob_keep"}, .selected_target = "ob_del"});
        // Manual group whose ONLY member is ob_del -> becomes empty/quarantined!
        ws.groups.push_back({.id = "grp_empty", .tag = "grp_empty", .name = "OnlyDel", .mode = "selector",
                             .static_members = {"ob_del"}, .selected_target = "ob_del"});

        ws.routing_schemes.push_back({
            .id = "rs_manual", .name = "Manual", .default_target = "ob_del",
            .rules = {{.id = "r_gone", .enabled = true, .target = "ob_del", .domains = {"domain:gone.test"}}}
        });
        ws.active_routing_scheme_id = "rs_manual";

        auto ws_json = glaze::write_json(ws);
        check(ws_json.has_value(), "dangling-ref seed serialized");

        // Refresh sub_full: ob_del disappears, ob_keep survives (renamed), group "🚀 Select" survives!
        constexpr std::string_view sub_yaml = R"yaml(
proxies:
  - {name: "Keep Renamed", type: trojan, server: keep.test, port: 443, password: "k", sni: keep.test}
proxy-groups:
  - {name: "🚀 Select", type: select, proxies: ["Keep Renamed", DIRECT]}
rules:
  - "DOMAIN-SUFFIX,sub.test,🚀 Select"
  - "MATCH,🚀 Select"
)yaml";
        auto res = provider::refresh_workspace_subscription(*ws_json, sub_yaml,
                                                            {.subscription_id = "sub_full", .format = provider::ProviderFormat::clash_yaml});
        check(res.ok, res.ok ? "full_config refresh ok" : "full_config refresh failed");
        if (!res.ok) return;
        check(res.matched_nodes == 1 && res.removed_nodes == 1 && res.matched_groups == 1,
              "full_config matched 1 node, removed 1 node, matched 1 group");
        auto ws2 = parse_ws(res.workspace_json);

        // 1. full_config group preserved id, tag, and selected_target!
        auto const* g_fc = find_grp(ws2, "grp_fc_sel");
        check(g_fc && g_fc->tag == "grp_fc_sel" && g_fc->selected_target == "ob_keep",
              "full_config group preserves id, immutable tag, and selected_target");
        // 2. grp_adv pruned ob_del and advanced selected_target to ob_keep
        auto const* g_adv = find_grp(ws2, "grp_adv");
        check(g_adv && g_adv->static_members == std::vector<std::string>{"ob_keep"} && g_adv->selected_target == "ob_keep",
              "dangling-ref policy prunes static_members and advances selected_target to first surviving member");
        // 3. grp_empty stays in ws.groups, selected_target cleared, reported in empty_group_ids
        auto const* g_emp = find_grp(ws2, "grp_empty");
        check(g_emp && g_emp->static_members.empty() && g_emp->selected_target.empty() &&
              std::ranges::contains(res.empty_group_ids, std::string("grp_empty")),
              "empty group kept with cleared selected_target and reported in empty_group_ids");
        // 4. ob_c1 and ob_c2 both marked detour_broken (transitive fail-closed!)
        auto const* c1 = find_ob(ws2, "ob_c1");
        auto const* c2 = find_ob(ws2, "ob_c2");
        check(c1 && c1->detour_broken && c2 && c2->detour_broken &&
              std::ranges::contains(res.broken_detour_ids, std::string("ob_c1")) &&
              std::ranges::contains(res.broken_detour_ids, std::string("ob_c2")),
              "broken detour_target marked detour_broken transitively (never leaked to direct)");
        // 5. Rule r_gone quarantined (NOT rewritten to direct!)
        auto r_it = std::ranges::find(ws2.routing_schemes, "rs_manual", &provider::WorkspaceRoutingScheme::id);
        check(r_it != ws2.routing_schemes.end() && r_it->rules[0].target == "ob_del" &&
              std::ranges::contains(res.quarantined_rule_ids, std::string("r_gone")),
              "missing-target rule quarantined rather than silently rewritten to direct");
        // 6. Missing default_target fell back to grp_proxy (since grp_proxy has alive members)
        check(r_it != ws2.routing_schemes.end() && r_it->default_target == "grp_proxy",
              "missing default_target falls back to grp_proxy when alive");

        // 7. When grp_proxy is ALSO empty (0 alive outbounds), missing default_target MUST fall back to "block" (NEVER "direct"!)
        provider::Workspace ws_dead{};
        ws_dead.schema_version = 2;
        ws_dead.groups.push_back({.id = "grp_proxy", .tag = "proxy", .name = "Proxy", .mode = "selector"});
        ws_dead.routing_schemes.push_back({.id = "rs1", .name = "S1", .default_target = "ob_nonexistent"});
        std::vector<provider::WorkspaceDiagnostic> diags;
        std::vector<std::string> warns;
        provider::reconcile_workspace_references(ws_dead, diags, warns);
        check(ws_dead.routing_schemes[0].default_target == "block",
              "fail-closed: missing default_target with dead grp_proxy falls back to 'block', never 'direct'");
        check(std::ranges::any_of(diags, [](auto const& d) { return d.code == "default_target_fallback"; }),
              "default_target_fallback diagnostic emitted");
    }
}

int main() {
    TempDir tmp("nexus-v2-pm");
    test_parsed_document_v2_clash_utf8_rulesets_rules(tmp);
    test_parsed_document_v2_singbox_sip008_uri(tmp);
    test_canonical_5tier_matcher_and_fail_closed();
    test_full_config_group_match_and_dangling_ref_policy();
    if (g_failures == 0) std::cout << "WORKSPACE V2 PARSER & MATCHER UNIT TESTS PASSED\n";
    return g_failures == 0 ? 0 : 1;
}
