#pragma once
// Round-3 Pass C1 Codex Audit regression tests (C-H4 default OR buckets, C-H5 exact ref / bad detour,
// C-M13 literal "DIRECT" proxy collision, C-H6 Windows root splitting, and Core M-12 16 MiB envelope guard).

inline void test_r3_c1_fixes(TempDir const& tmp) {
    // C-H4: sing-box default OR buckets within a rule (domain + domain_suffix -> or { ... })
    constexpr std::string_view kOrBucketSb = R"json({
      "outbounds": [
        {"type": "direct", "tag": "direct"},
        {"type": "socks", "tag": "proxy-a", "server": "127.0.0.1", "server_port": 1080}
      ],
      "route": {
        "rules": [
          {"domain": ["exact.example.org"], "domain_suffix": [".suffix.example.org"], "action": "reject"},
          {"type": "logical", "mode": "and", "rules": [
            {"domain": ["a.test"], "domain_suffix": [".b.test"]},
            {"port": [443], "port_range": ["8000:8080"]}
          ], "outbound": "proxy-a"}
        ],
        "final": "direct"
      }
    })json";
    auto or_res = provider::convert_config_to_kdl(kOrBucketSb, {.secrets_dir = tmp.path.string()});
    check(or_res.has_value(), or_res ? "R3 C-H4 OR-bucket convert ok" : or_res.error());
    if (or_res) {
        auto parsed = config::parse_kdl(or_res->first);
        check(parsed.has_value(), parsed ? "R3 C-H4 KDL parses" : parsed.error());
        check(or_res->first.contains("or {") && or_res->first.contains("domain \"exact.example.org\"") &&
              or_res->first.contains("domain-suffix \"suffix.example.org\""),
              "R3 C-H4 keeps domain + domain_suffix as OR alternatives in one rule");
        check(or_res->first.contains("and {"), "R3 C-H4 keeps distinct logical AND sub-rules intact");
    }

    // C-H5: Explicitly malformed non-string detour rejects fail-closed rather than silently routing direct.
    constexpr std::string_view kBadDetourSb = R"json({
      "outbounds": [
        {"type": "direct", "tag": "direct"},
        {"type": "socks", "tag": "bad-ob", "server": "127.0.0.1", "server_port": 1080, "detour": 123}
      ],
      "route": {"final": "direct"}
    })json";
    auto bad_dt = provider::convert_config_to_kdl(kBadDetourSb, {.secrets_dir = tmp.path.string()});
    check(!bad_dt.has_value(), "R3 C-H5 non-string outbound detour rejected fail-closed");

    // C-M13: Literal proxy named "DIRECT" (type != "direct") must not hijack explicit direct alias or become direct.
    constexpr std::string_view kNamedDirectSb = R"json({
      "outbounds": [
        {"type": "direct", "tag": "go-direct"},
        {"type": "socks", "tag": "DIRECT", "server": "127.0.0.1", "server_port": 1080},
        {"type": "http", "tag": "edge", "server": "127.0.0.1", "server_port": 8080, "detour": "DIRECT"}
      ],
      "route": {
        "rules": [{"domain_suffix": [".corp.test"], "outbound": "DIRECT"}],
        "final": "go-direct"
      }
    })json";
    auto nd_res = provider::convert_config_to_kdl(kNamedDirectSb, {.secrets_dir = tmp.path.string()});
    check(nd_res.has_value(), nd_res ? "R3 C-M13 literal proxy named DIRECT converts" : nd_res.error());
    if (nd_res) {
        auto parsed = config::parse_kdl(nd_res->first);
        check(parsed.has_value(), parsed ? "R3 C-M13 KDL parses" : parsed.error());
        if (parsed && parsed->ordered_tcp && !parsed->ordered_tcp->rules.empty()) {
            auto const& r = parsed->ordered_tcp->rules.front();
            check(r.action == config::OrderedTcpAction::route && r.outbound >= 2,
                  "R3 C-M13 route referencing proxy 'DIRECT' targets proxy outbound index (>= 2), not built-in direct (0)");
        }
        check(nd_res->first.contains("detour \"DIRECT\"") && !nd_res->first.contains("detour \"direct\""),
              "R3 C-M13 detour referencing proxy 'DIRECT' preserves proxy tag instead of collapsing to direct");
    }

    // C-H6: Complete Windows drive / UNC / extended root splitting before handle-relative walk.
    auto sp_drv = provider::split_windows_absolute_root("C:\\nexus\\secrets\\a");
    check(sp_drv && sp_drv->root == "C:\\" && sp_drv->parts == std::vector<std::string>{"nexus", "secrets", "a"},
          "R3 C-H6 split drive root + parts");
    auto sp_unc = provider::split_windows_absolute_root("\\\\filesrv\\share\\dir\\sec");
    check(sp_unc && sp_unc->root == "\\\\filesrv\\share\\" && sp_unc->parts == std::vector<std::string>{"dir", "sec"},
          "R3 C-H6 split UNC share root + parts");
    auto sp_ext = provider::split_windows_absolute_root("\\\\?\\C:\\nexus\\sec");
    check(sp_ext && sp_ext->root == "\\\\?\\C:\\" && sp_ext->parts == std::vector<std::string>{"nexus", "sec"},
          "R3 C-H6 split extended drive root + parts");
    auto sp_ext_unc = provider::split_windows_absolute_root("\\\\?\\UNC\\srv\\sh\\sub");
    check(sp_ext_unc && sp_ext_unc->root == "\\\\?\\UNC\\srv\\sh\\" && sp_ext_unc->parts == std::vector<std::string>{"sub"},
          "R3 C-H6 split extended UNC root + parts");
    check(!provider::split_windows_absolute_root("C:\\nexus\\..\\escape").has_value(),
          "R3 C-H6 reject parent traversal in Windows path");

    // A compact snapshot should remain usable when the full defaults would
    // have pushed the envelope past 16 MiB. Check the actual limit separately.
    std::string big_ws = "{\"schema_version\":2,\"revision\":1,\"updated_at_ms\":1000,\"outbounds\":[";
    for (int i = 0; i < 12000; ++i) {
        if (i) big_ws.push_back(',');
        big_ws += "{\"id\":\"o" + std::to_string(i) + "\"}";
    }
    auto compact = provider::seal_workspace_sync(big_ws + "]}", "pass-phrase-1234", "box");
    auto opened = provider::open_workspace_sync(compact.envelope_json, "pass-phrase-1234");
    check(compact.ok && opened.ok && opened.workspace_json.contains("\"o11999\"") &&
          opened.workspace_json.size() < 8u * 1024u * 1024u, "large compact snapshots remain readable");
    for (int i = 12000; i < 70000; ++i)
        big_ws += ",{\"id\":\"o" + std::to_string(i) + "\"}";
    big_ws += "]}";
    auto over_res = provider::seal_workspace_sync(big_ws, "pass-phrase-1234", "box");
    check(!over_res.ok && !over_res.errors.empty() && over_res.errors.front().contains("16 MiB"),
          "R3 M-12 seal_workspace_sync fast-fails cleanly when base64 envelope exceeds 16 MiB");
}
