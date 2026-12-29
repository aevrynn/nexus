// Workspace v2 unit tests: Strict v2 Validation, O(N) Compiler, Safety Fuse, Memoized Secrets, Sandboxed raw_kdl, Share/Sync v2.
#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

import std;
import config;
import crypto;
import encoding.base64;
import encoding.hex;
import glaze;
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

    auto extract_block(std::string_view kdl, std::string_view header) -> std::string {
        auto pos = kdl.find(header);
        if (pos == std::string_view::npos) return {};
        auto brace = kdl.find('{', pos);
        if (brace == std::string_view::npos) return {};
        int depth = 0;
        bool in_str = false;
        for (std::size_t i = brace; i < kdl.size(); ++i) {
            char c = kdl[i];
            if (c == '"' && (i == 0 || kdl[i - 1] != '\\')) in_str = !in_str;
            if (in_str) continue;
            if (c == '{') ++depth;
            else if (c == '}' && --depth == 0) return std::string(kdl.substr(pos, i - pos + 1));
        }
        return {};
    }

    auto make_ob(std::string id, std::string name, std::string srv, std::string sub = "", bool pinned = false)
        -> provider::WorkspaceOutbound {
        provider::WorkspaceOutbound o{};
        o.id = id; o.tag = id; o.name = name; o.subscription_id = sub; o.kind = "protocol"; o.pinned = pinned;
        o.node.protocol = "vless"; o.node.server = srv; o.node.port = 443;
        o.node.password = "11111111-2222-3333-4444-555555555555";
        o.node.tls.enabled = true; o.node.tls.sni = srv;
        return o;
    }

    auto test_strict_v2_version_and_host_inbounds_enforcement() -> void {
        constexpr std::string_view v1_ws = R"json({
          "schema_version": 1, "revision": 77,
          "profiles": [{"id": "h1", "remarks": "N1", "kind": "node",
            "node": {"protocol": "trojan", "server": "h1.test", "port": 443, "password": "p1", "tls": {"enabled": true, "sni": "h1.test"}}}]
        })json";
        constexpr std::string_view v2_ws = R"json({
          "schema_version": 2,
          "outbounds": [{"id": "ob_1", "tag": "ob_1", "name": "N1", "kind": "protocol",
            "node": {"protocol": "trojan", "server": "h1.test", "port": 443, "password": "p1", "tls": {"enabled": true, "sni": "h1.test"}}}]
        })json";
        constexpr std::string_view v2_host = R"json({"schema_version":2,"platform":"desktop-linux","inbounds":[{"tag":"m","type":"mixed","listen":"127.0.0.1:7890"}]})json";
        constexpr std::string_view v1_host = R"json({"schema_version":1,"platform":"desktop-linux","desktop":{"enable_mixed":true,"mixed_listen":"127.0.0.1:7890"}})json";
        constexpr std::string_view no_inbounds_host = R"json({"schema_version":2,"platform":"desktop-linux"})json";

        auto no_version = provider::compose_workspace(R"({"outbounds":[]})", v2_host);
        check(!no_version.ok && !no_version.errors.empty() && no_version.errors[0].contains("schema_version"),
              "missing workspace schema_version must not inherit the in-memory default");
        auto r_v1_ws = provider::compose_workspace(v1_ws, v2_host);
        check(!r_v1_ws.ok && !r_v1_ws.errors.empty() && r_v1_ws.errors[0].contains("schema_version"),
              "compose_workspace rejects schema_version 1 workspace cleanly");
        auto r_v1_host = provider::compose_workspace(v2_ws, v1_host);
        check(!r_v1_host.ok && !r_v1_host.errors.empty() && r_v1_host.errors[0].contains("schema_version"),
              "compose_workspace rejects schema_version 1 HostConfig cleanly");
        auto r_no_in = provider::compose_workspace(v2_ws, no_inbounds_host);
        check(!r_no_in.ok && !r_no_in.errors.empty() && r_no_in.errors[0].contains("inbounds"),
              "compose_workspace requires canonical v2 HostConfig.inbounds[]");
    }

    auto test_on_compiler_stability_safety_fuse_dns_inbounds(TempDir const& tmp) -> void {
        provider::Workspace ws{};
        ws.schema_version = 2;
        ws.subscriptions.push_back({.id = "sub1", .name = "Sub1", .kind = "node_list"});
        // Add 2 special outbounds (ob_a for scheme A, ob_b for scheme B), 1 pinned, 1 manual, 1 broken detour, plus 600 sub nodes!
        ws.outbounds.push_back(make_ob("ob_a", "Node A", "a.example.test", "sub1"));
        ws.outbounds.push_back(make_ob("ob_b", "Node B", "b.example.test", "sub1"));
        ws.outbounds.push_back(make_ob("ob_pin", "Pinned", "pin.example.test", "sub1", true));
        ws.outbounds.push_back(make_ob("ob_man", "Manual", "man.example.test", ""));
        auto broken = make_ob("ob_broken", "Broken", "br.example.test", "");
        broken.detour_broken = true;
        ws.outbounds.push_back(std::move(broken));
        for (int i = 0; i < 600; ++i)
            ws.outbounds.push_back(make_ob(std::format("ob_s{:03d}", i), std::format("🇭🇰 Sub {}", i),
                                           std::format("s{}.example.test", i), "sub1"));

        ws.groups.push_back({.id = "grp_proxy", .tag = "proxy", .name = "Proxy", .mode = "selector",
                             .filters = {{.subscription_id = "*"}}, .selected_target = "ob_a"});
        ws.groups.push_back({.id = "grp_auto", .tag = "grp_auto", .name = "Auto", .mode = "url-test",
                             .static_members = {"ob_a", "ob_b"}});
        ws.groups.push_back({.id = "grp_empty", .tag = "grp_empty", .name = "Empty", .mode = "selector"});

        ws.rule_sets.push_back({.tag = "rs_rem", .source_type = "remote", .url = "https://rules.example.test/a.nxmm", .format = "nxmm"});

        // Scheme A uses ob_a + rs_rem + rule pointing to grp_empty + 260 domain rules (proves >240 DNS rule cap removed!)
        provider::WorkspaceRoutingScheme rs_a{.id = "rs_a", .name = "Scheme A", .default_target = "grp_auto"};
        rs_a.rules.push_back({.id = "r_a_node", .enabled = true, .scope = "routing_only", .target = "ob_a", .domains = {"domain:only-a.test"}});
        rs_a.rules.push_back({.id = "r_a_rs", .enabled = true, .scope = "routing_only", .target = "direct", .rule_sets = {"rs_rem"}});
        rs_a.rules.push_back({.id = "r_a_empty", .enabled = true, .scope = "routing_only", .target = "grp_empty", .domains = {"domain:empty.test"}});
        for (int i = 0; i < 260; ++i) {
            rs_a.rules.push_back({.id = std::format("r_dns_{}", i), .enabled = true, .scope = "both", .target = "direct",
                                  .domains = {std::format("domain:d{}.cn.test", i)}});
        }
        // Scheme B uses ob_b + ZERO rule-sets!
        provider::WorkspaceRoutingScheme rs_b{.id = "rs_b", .name = "Scheme B", .default_target = "grp_proxy"};
        rs_b.rules.push_back({.id = "r_b_node", .enabled = true, .scope = "routing_only", .target = "ob_b", .domains = {"domain:only-b.test"}});
        ws.routing_schemes = {rs_a, rs_b};
        ws.active_routing_scheme_id = "rs_a";

        ws.dns.mode = "simple";
        ws.dns.simple.bootstrap_dns = "223.5.5.5";
        ws.dns.simple.direct_dns = {"https://dns.alidns.com/dns-query"};
        ws.dns.simple.remote_dns = {"https://1.1.1.1/dns-query"};
        ws.dns.simple.remote_detour_target = "grp_auto";
        ws.dns.simple.custom_servers.push_back({.tag = "corp-dns", .address = "https://dns.corp.test/dns-query", .detour_target = "ob_man"});

        // HostConfig with canonical inbounds[] + safety fuse max_emitted_outbounds = 32
        provider::HostConfig host{};
        host.schema_version = 2;
        host.platform = "desktop-linux";
        host.max_emitted_outbounds = 32;
        host.auto_detect_interface = true;
        host.find_process = true;
        host.inbounds = {
            {.tag = "m1", .type = "mixed", .listen = "127.0.0.1:7890"},
            {.tag = "h1", .type = "http", .listen = "127.0.0.1:7891", .username = "u", .password = "p"},
            {.tag = "s1", .type = "socks5", .listen = "127.0.0.1:7892"},
        };

        auto host_json = glaze::write_json(host);
        auto ws_a_json = glaze::write_json(ws);
        ws.active_routing_scheme_id = "rs_b";
        auto ws_b_json = glaze::write_json(ws);
        check(host_json && ws_a_json && ws_b_json, "v2 compiler fixtures serialized");

        auto sec_dir = (tmp.path / "comp-sec").string();
        auto res_a = provider::compose_workspace(*ws_a_json, *host_json, {.secrets_dir = sec_dir});
        auto res_b = provider::compose_workspace(*ws_b_json, *host_json, {.secrets_dir = sec_dir});
        if (!res_a.ok) for (auto const& e : res_a.errors) std::cerr << "res_a err: " << e << '\n';
        if (!res_b.ok) for (auto const& e : res_b.errors) std::cerr << "res_b err: " << e << '\n';
        check(res_a.ok && res_b.ok, "both scheme A and scheme B compose cleanly");
        if (!res_a.ok || !res_b.ok) return;

        // 1. Both pass config::parse_kdl!
        auto cfg_a = config::parse_kdl(res_a.kdl);
        auto cfg_b = config::parse_kdl(res_b.kdl);
        check(cfg_a.has_value(), cfg_a ? "scheme A KDL valid" : "scheme A parse_kdl: " + cfg_a.error());
        check(cfg_b.has_value(), cfg_b ? "scheme B KDL valid" : "scheme B parse_kdl: " + cfg_b.error());

        // 2. Deterministic safety fuse clamped to <= 32, preserving selected/pinned/manual/scheme-targets!
        check(res_a.emitted_outbound_tags.size() == 32,
              std::format("safety fuse emitted exactly 32 outbounds, got {}", res_a.emitted_outbound_tags.size()));
        check(std::ranges::contains(res_a.emitted_outbound_tags, std::string("ob_a")) &&
              std::ranges::contains(res_a.emitted_outbound_tags, std::string("ob_b")) &&
              std::ranges::contains(res_a.emitted_outbound_tags, std::string("ob_pin")) &&
              std::ranges::contains(res_a.emitted_outbound_tags, std::string("ob_man")),
              "safety fuse prioritized selected, scheme targets, pinned, and manual outbounds");
        check(!std::ranges::contains(res_a.emitted_outbound_tags, std::string("ob_broken")),
              "detour_broken outbound excluded from KDL");
        check(std::ranges::any_of(res_a.diagnostics, [](auto const& d) { return d.code == "outbound_capped"; }),
              "safety fuse emitted outbound_capped diagnostic");

        // 3. BYTE-IDENTICAL outbounds {} AND http-clients {} across routing scheme switch!
        auto ob_a = extract_block(res_a.kdl, "outbounds {");
        auto ob_b = extract_block(res_b.kdl, "outbounds {");
        auto hc_a = extract_block(res_a.kdl, "http-clients {");
        auto hc_b = extract_block(res_b.kdl, "http-clients {");
        check(!ob_a.empty() && ob_a == ob_b, "outbounds {} block is BYTE-IDENTICAL across routing scheme switches");
        check(!hc_a.empty() && hc_a == hc_b, "http-clients {} block is BYTE-IDENTICAL across scheme switches (even when scheme B has 0 rule-sets)");

        // 4. Smart KDL features: display-name, selected, probe-concurrency 8, idle-timeout-ms 1800000, route-mode global, inbounds[], DNS detour + >240 DNS rules!
        check(res_a.kdl.contains("display-name \"Node A\""), "display-name emitted on outbound");
        check(res_a.kdl.contains("selected \"ob_a\""), "selected emitted on selector group");
        check(res_a.kdl.contains("probe-concurrency 8") && res_a.kdl.contains("idle-timeout-ms 1800000"),
              "probe-concurrency 8 and idle-timeout-ms 1800000 emitted on url-test group");
        check(res_a.kdl.contains("- \"route-mode\" \"global\" to=\"grp_auto\""),
              "route-mode global wired to active scheme's default_target (grp_auto)");
        check(res_b.kdl.contains("- \"route-mode\" \"global\" to=\"proxy\""),
              "scheme B route-mode global wired to proxy");
        check(res_a.kdl.contains("inbound \"m1\" type=\"mixed\"") &&
              res_a.kdl.contains("inbound \"h1\" type=\"http\"") &&
              res_a.kdl.contains("inbound \"s1\" type=\"socks5\""),
              "HostConfig.inbounds[] multi-inbound definitions emitted cleanly");
        check(res_a.kdl.contains("detour=\"grp_auto\"") && res_a.kdl.contains("server \"corp-dns\"") && res_a.kdl.contains("detour=\"ob_man\""),
              "DNS remote_detour_target and custom_servers[].detour_target emitted");
        check(res_a.kdl.contains("domain-suffix=\"d259.cn.test\""),
              "old max_dns_rules=240 cap removed (rule #259 emitted)");

        // 5. Fail-closed empty-group omission + rule quarantine
        check(!res_a.kdl.contains("outbound \"grp_empty\""), "0-member group NEVER emitted to KDL");
        check(std::ranges::contains(res_a.omitted_group_ids, std::string("grp_empty")), "empty group reported in omitted_group_ids");
        check(std::ranges::contains(res_a.quarantined_rule_ids, std::string("r_a_empty")), "rule targeting empty group quarantined");

        // 6. default_target == "block" fails closed cleanly (catch-all reject + valid KDL)
        ws.routing_schemes[1].default_target = "block";
        ws.active_routing_scheme_id = "rs_b";
        auto ws_blk = glaze::write_json(ws);
        auto res_blk = provider::compose_workspace(*ws_blk, *host_json, {.secrets_dir = sec_dir});
        check(res_blk.ok && res_blk.kdl.contains("- action=\"reject\""), "default_target=block emits catch-all reject");
        check(res_blk.ok && config::parse_kdl(res_blk.kdl).has_value(), "default_target=block KDL parses cleanly");
    }

    auto test_memoized_secrets_and_prev_gen_gc(TempDir const& tmp) -> void {
        auto sec_dir = tmp.path / "memo-sec";
        constexpr std::string_view ws = R"json({
          "schema_version": 2,
          "outbounds": [{"id": "ob_1", "tag": "ob_1", "name": "N1", "kind": "protocol",
            "node": {"protocol": "vless", "server": "198.51.100.1", "port": 443,
                     "password": "11111111-2222-3333-4444-555555555555", "tls": {"enabled": true, "sni": "n1.test"}}}],
          "groups": [{"id": "grp_proxy", "tag": "proxy", "name": "Proxy", "mode": "selector", "filters": [{"subscription_id": "*"}]}],
          "routing_schemes": [{"id": "rs1", "name": "Default", "default_target": "grp_proxy"}],
          "active_routing_scheme_id": "rs1"
        })json";
        constexpr std::string_view host = R"json({"schema_version":2,"platform":"desktop-linux","inbounds":[{"tag":"m","type":"mixed","listen":"127.0.0.1:7890"}]})json";

        auto r1 = provider::compose_workspace(ws, host, {.secrets_dir = sec_dir.string()});
        check(r1.ok && r1.secret_files.size() == 1, "first compose wrote 1 secret file");
        if (!r1.ok || r1.secret_files.empty()) return;
#if !defined(_WIN32)
        struct stat st1{};
        check(::stat(r1.secret_files[0].c_str(), &st1) == 0 && (st1.st_mode & 0777) == 0600, "secret file is 0600");
        auto r2 = provider::compose_workspace(ws, host, {.secrets_dir = sec_dir.string()});
        check(r2.ok && r2.secret_files == r1.secret_files, "second compose succeeded with same secret path");
        struct stat st2{};
        check(::stat(r2.secret_files[0].c_str(), &st2) == 0 && st1.st_ino == st2.st_ino &&
              st1.st_mtim.tv_sec == st2.st_mtim.tv_sec && st1.st_mtim.tv_nsec == st2.st_mtim.tv_nsec,
              "memoized write_hashed_secret skipped rewriting existing matching 0600 secret (inode & mtime preserved)");
#endif
        // Prev-gen-safe GC: keep active ∪ prev_gen, delete older orphan!
        auto prev_f = sec_dir / "vless-uuid-prevgen.secret";
        auto orphan_f = sec_dir / "vless-uuid-orphan.secret";
        { std::ofstream(prev_f) << "prev"; std::ofstream(orphan_f) << "old"; }
        auto gc = provider::gc_orphan_secrets(sec_dir.string(), r1.secret_files, {prev_f.string()});
        check(gc.removed == 1 && std::filesystem::exists(r1.secret_files[0]) &&
              std::filesystem::exists(prev_f) && !std::filesystem::exists(orphan_f),
              "prev-gen-safe GC kept active + previous_generation secrets and removed only older orphan");
    }

    auto test_sandboxed_raw_kdl_and_sync_v2_strict(TempDir const& tmp) -> void {
        constexpr std::string_view host = R"json({
          "schema_version": 2, "platform": "desktop-linux",
          "state_dir": "/tmp/nx-sb-state", "control_socket": "/tmp/nx-sb-ctl.sock",
          "inbounds": [{"tag": "m-host", "type": "mixed", "listen": "127.0.0.1:7890"}]
        })json";
        // Reject untrusted raw_kdl with forbidden local paths
        constexpr std::pair<std::string_view, std::string_view> bad_raws[]{
            {"libraries", R"(libraries { library "test" path="/tmp/test.so"; }
outbounds { direct; }
routing { final "direct"; })"},
            {"plugin-in", R"(inbounds { plugin "inject" { library "/tmp/test.so"; }; }
outbounds { direct; }
routing { final "direct"; })"},
            {"plugin-out", R"(outbounds { direct; outbound "edge" type="plugin" { library "/tmp/test.so"; server "192.0.2.1:443"; }; }
routing { final "edge"; })"},
            {"key-file", "outbounds { outbound \"s\" type=\"shadowsocks\" { server host=\"1.1.1.1\" port=443; method \"aes-256-gcm\"; key-file \"/etc/shadow\"; }; direct; }\nrouting { final \"direct\"; }\n"},
            {"ca-file", "outbounds { outbound \"t\" type=\"trojan\" { server host=\"1.1.1.1\" port=443; tls { ca-file \"/etc/ca.pem\"; }; }; direct; }\nrouting { final \"direct\"; }\n"},
            {"rule-set-path", "outbounds { direct; }\nrouting { rule-sets { rule-set \"r\" path=\"/etc/passwd\"; }; final \"direct\"; }\n"},
            {"log-file", "log { file \"/tmp/evil.log\"; }\noutbounds { direct; }\nrouting { final \"direct\"; }\n"},
            {"control-socket", "control socket=\"/tmp/evil.sock\"\noutbounds { direct; }\nrouting { final \"direct\"; }\n"},
            {"state-dir", "state { directory \"/tmp/evil-state\"; }\noutbounds { direct; }\nrouting { final \"direct\"; }\n"},
        };
        for (auto [label, kdl] : bad_raws) {
            auto r = provider::compose_raw_kdl_override(kdl, host, {.secrets_dir = (tmp.path / "rk").string(), .untrusted_raw_kdl = true});
            check(!r.ok && !r.errors.empty(), std::format("untrusted raw_kdl rejected forbidden {}", label));
        }
        constexpr std::string_view inactive = R"json({"schema_version":2,
            "raw_configs":[{"id":"unused","kdl":"outbounds { \"pl\\u{75}gin\" \"edge\"; }"}]})json";
        auto imported = provider::compose_workspace(inactive, host, {});
        check(!imported.ok && !imported.errors.empty() && imported.errors.front().contains("plugin"),
              "workspace rejects escaped plugin identifiers even in inactive raw profiles");
        // Clean untrusted raw_kdl succeeds with host AST override + optional workspace DNS override
        constexpr std::string_view clean_raw =
            "inbounds { inbound \"old\" type=\"mixed\" { listen \"127.0.0.1:9999\"; authentication \"none\"; }; }\n"
            "outbounds { outbound \"direct\" type=\"direct\"; outbound \"block\" type=\"block\"; }\n"
            "routing { final \"direct\"; }\n";
        constexpr std::string_view dns_ws = R"json({
          "schema_version": 2,
          "dns": {"mode": "simple", "simple": {"direct_dns": ["223.5.5.5"], "remote_dns": ["1.1.1.1"]}}
        })json";
        auto ok_r = provider::compose_raw_kdl_override(
            clean_raw, host, {.secrets_dir = (tmp.path / "rk-ok").string(), .untrusted_raw_kdl = true, .override_dns = true}, dns_ws);
        check(ok_r.ok, ok_r.ok ? "clean untrusted raw_kdl host-override ok" : "raw_kdl failed: " + (ok_r.errors.empty() ? "" : ok_r.errors[0]));
        if (ok_r.ok) {
            check(!ok_r.kdl.contains("inbound \"old\"") && ok_r.kdl.contains("inbound \"m-host\"") &&
                  ok_r.kdl.contains("/tmp/nx-sb-ctl.sock") && ok_r.kdl.contains("/tmp/nx-sb-state") &&
                  ok_r.kdl.contains("server \"direct-dns-0\""),
                  "raw_kdl host-override injected host inbounds, control, state, and optional workspace DNS");
            check(config::parse_kdl(ok_r.kdl).has_value(), "sandboxed raw_kdl host-override passes config::parse_kdl");
        }
        // Half-specified LAN credentials must fail closed instead of binding 0.0.0.0 with authentication "none"
        constexpr std::string_view half_user_host = R"json({
          "schema_version": 2, "platform": "desktop-linux",
          "inbounds": [{"tag": "lan-in", "type": "mixed", "listen": "127.0.0.1:7891", "allow_lan": true, "username": "alice"}]
        })json";
        constexpr std::string_view half_pass_host = R"json({
          "schema_version": 2, "platform": "desktop-linux",
          "inbounds": [{"tag": "lan-in", "type": "mixed", "listen": "127.0.0.1:7891", "allow_lan": true, "password": "secret"}]
        })json";
        auto r_hu = provider::compose_raw_kdl_override(clean_raw, half_user_host, {.secrets_dir = (tmp.path / "rk-hu").string()});
        auto r_hp = provider::compose_raw_kdl_override(clean_raw, half_pass_host, {.secrets_dir = (tmp.path / "rk-hp").string()});
        check(!r_hu.ok && !r_hu.errors.empty() && r_hu.errors[0].contains("username and password"),
              "half-specified LAN username-only fails closed");
        check(!r_hp.ok && !r_hp.errors.empty() && r_hp.errors[0].contains("username and password"),
              "half-specified LAN password-only fails closed");
        constexpr std::string_view full_auth_host = R"json({
          "schema_version": 2, "platform": "desktop-linux",
          "inbounds": [{"tag": "lan-in", "type": "mixed", "listen": "127.0.0.1:7891", "allow_lan": true, "username": "alice", "password": "secret"}]
        })json";
        auto r_nosec = provider::compose_raw_kdl_override(clean_raw, full_auth_host, {});
        check(!r_nosec.ok && !r_nosec.errors.empty() && r_nosec.errors[0].contains("secrets_dir"),
              "password-authenticated host inbound without secrets_dir fails closed");

        // A valid envelope must contain a versioned bundle, even without files.
        std::string unwrapped = R"({"schema_version":2,"revision":9,"updated_at_ms":1700000010,"outbounds":[]})";
        std::array<std::uint8_t, 16> salt{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        std::array<std::uint8_t, 24> nonce{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24};
        auto salt_b64 = encoding::encode_base64(salt, false, true);
        auto nonce_b64 = encoding::encode_base64(nonce, false, true);
        auto aad = std::format("nexus-sync-v1|scrypt|16384|8|1|xchacha20-poly1305|{}|{}|9|1700000010", salt_b64, nonce_b64);
        auto key = crypto::scrypt_derive_key("sync-pass", salt, 16384, 8, 1, 32, 64u * 1024u * 1024u);
        auto pt_span = std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(unwrapped.data()), unwrapped.size());
        auto pt_sha = crypto::digest(crypto::Hash::sha256, pt_span);
        auto ct = crypto::seal(crypto::Aead::xchacha20_poly1305, *key, nonce, pt_span,
                               {reinterpret_cast<std::uint8_t const*>(aad.data()), aad.size()});
        auto unwrapped_env = std::format(
            R"({{"format":"nexus-sync-v1","kdf":"scrypt","kdf_n":16384,"kdf_r":8,"kdf_p":1,"aead":"xchacha20-poly1305","salt_b64":"{}","nonce_b64":"{}","revision":9,"updated_at_ms":1700000010,"device_label":"raw","plaintext_sha256":"{}","ciphertext_b64":"{}"}})",
            salt_b64, nonce_b64, encoding::hex_encode(*pt_sha), encoding::encode_base64(*ct, false, true));
        auto opened_raw = provider::open_workspace_sync(unwrapped_env, "sync-pass");
        check(!opened_raw.ok && !opened_raw.errors.empty() && opened_raw.errors[0].contains("sync bundle version"),
              "open_workspace_sync rejects unwrapped workspace JSON");

        // Sync v2 seals and opens canonical v2 payload cleanly
        std::string v2_pt = R"({"schema_version":2,"revision":10,"updated_at_ms":1700000020,"outbounds":[{"id":"ob_1","tag":"ob_1","name":"SyncV2","kind":"protocol","node":{"protocol":"trojan","server":"198.51.100.9","port":443,"password":"pw","tls":{"enabled":true,"sni":"ls.test"}}}]})";
        auto sealed = provider::seal_workspace_sync(v2_pt, "sync-pass", "box-v2");
        check(sealed.ok && sealed.blob_name == "nexus-workspace-v2.enc", "seal_workspace_sync produces v2 blob");
        auto opened = provider::open_workspace_sync(sealed.envelope_json, "sync-pass");
        check(opened.ok && opened.revision == 10 && opened.device_label == "box-v2",
              "open_workspace_sync round-trips Workspace v2 cleanly");
        provider::Workspace ws_rt{};
        check(opened.ok && !glaze::read<glaze::opts{.error_on_unknown_keys = false}>(ws_rt, opened.workspace_json) &&
              ws_rt.schema_version == 2 && ws_rt.outbounds.size() == 1 && ws_rt.outbounds[0].name == "SyncV2",
              "decrypted Workspace v2 preserves outbound and revision");
    }

    auto test_wave8_9_reality_ssh_and_probe_status_emit(TempDir const& tmp) -> void {
        constexpr std::string_view ws_json = R"json({
          "schema_version": 2, "revision": 12, "updated_at_ms": 1700000100,
          "outbounds": [
            {
              "id": "ob_rw", "tag": "ob_rw", "name": "RealityWS", "kind": "protocol",
              "node": {
                "protocol": "vless", "server": "198.51.100.30", "port": 443,
                "password": "11111111-2222-3333-4444-555555555555",
                "tls": { "enabled": true, "sni": "cover.example.com", "reality_public_key": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", "reality_short_id": "a1b2" },
                "transport": { "type": "websocket", "path": "/ws-r", "host": "cover.example.com" }
              }
            },
            {
              "id": "ob_rh", "tag": "ob_rh", "name": "RealityHU", "kind": "protocol",
              "node": {
                "protocol": "vless", "server": "198.51.100.31", "port": 443,
                "password": "11111111-2222-3333-4444-555555555555",
                "tls": { "enabled": true, "sni": "cover.example.com", "reality_public_key": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff" },
                "transport": { "type": "httpupgrade", "path": "/hu-r", "host": "cover.example.com" }
              }
            },
            {
              "id": "ob_ssh", "tag": "ob_ssh", "name": "SshPass", "kind": "protocol",
              "node": {
                "protocol": "ssh", "server": "198.51.100.32", "port": 22,
                "username": "ops", "password": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
                "extra": {
                  "ssh_host_key_sha256": ["00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"],
                  "ssh_private_key_passphrase": "vault-passphrase",
                  "ssh_client_version": "SSH-2.0-OpenSSH_9.6"
                }
              }
            }
          ],
          "groups": [
            {
              "id": "grp_proxy", "tag": "proxy", "name": "Proxy", "mode": "url-test",
              "static_members": ["ob_rw", "ob_rh", "ob_ssh"],
              "probe": { "url": "https://www.gstatic.com/generate_204", "interval_ms": 180000, "timeout_ms": 5000, "tolerance_ms": 50, "expected_status": "200-399" }
            }
          ]
        })json";
        constexpr std::string_view host_json = R"json({
          "schema_version": 2, "platform": "desktop-linux",
          "inbounds": [{"tag": "s5", "type": "socks5", "listen": "127.0.0.1:1080"}]
        })json";
        auto sec_dir = (tmp.path / "wave89-secrets").string();
        auto out = provider::compose_workspace(ws_json, host_json, {.secrets_dir = sec_dir});
        check(out.ok, "wave8/9 workspace compose succeeded");
        check(out.kdl.contains("reality {") && out.kdl.contains("transport \"websocket\"") &&
              out.kdl.contains("transport \"httpupgrade\""),
              "REALITY preserved alongside WebSocket and HTTPUpgrade transports");
        check(out.kdl.contains("private-key-passphrase-file") && out.kdl.contains("client-version \"SSH-2.0-OpenSSH_9.6\""),
              "SSH emits private-key-passphrase-file and client-version");
        check(out.kdl.contains("probe-expected-status \"200-399\""),
              "group probe emits probe-expected-status");
        auto parsed = config::parse_kdl(out.kdl);
        check(parsed.has_value(), "wave8/9 emitted KDL parses cleanly");
    }
}

int main() {
    TempDir tmp("nexus-v2-comp");
    test_strict_v2_version_and_host_inbounds_enforcement();
    test_on_compiler_stability_safety_fuse_dns_inbounds(tmp);
    test_memoized_secrets_and_prev_gen_gc(tmp);
    test_sandboxed_raw_kdl_and_sync_v2_strict(tmp);
    test_wave8_9_reality_ssh_and_probe_status_emit(tmp);
    if (g_failures == 0) std::cout << "WORKSPACE V2 COMPILER UNIT TESTS PASSED\n";
    return g_failures == 0 ? 0 : 1;
}
