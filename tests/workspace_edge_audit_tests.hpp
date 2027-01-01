#pragma once
#include "endpoint_options.hpp"
// Round-2 Codex Audit Workspace v2 regression tests (C-H1, C-H4 #2, C-H5 #1/#2,
// C-M2, C-M4, C-M13 explicit direct detour, and r2c2 M-12 custom_kdl sync bundling).

namespace {
    void test_r2_workspace_predicates_and_http_clients() {
        // C-H4 #2: Refresh preserves distinct conjunctive predicate groups (never flattens into single OR)
        constexpr std::string_view kInitWs = R"json({
          "schema_version": 2,
          "subscriptions": [{"id": "sub_r2", "name": "R2", "kind": "full_config"}],
          "routing_schemes": [{"id": "rs_sub_r2", "name": "R2", "source_subscription_id": "sub_r2"}],
          "active_routing_scheme_id": "rs_sub_r2",
          "dns": {
            "mode": "simple",
            "simple": {
              "direct_dns": ["223.5.5.5"],
              "remote_dns": ["https://1.1.1.1/dns-query"],
              "custom_servers": [{"tag": "cf-dns", "address": "1.1.1.1"}]
            }
          }
        })json";
        constexpr std::string_view kGroupedSb = R"json({
          "dns": {"servers": [{"tag": "cf-dns", "type": "udp", "server": "1.1.1.1"}]},
          "http_clients": [{
            "tag": "corp-hc", "detour": "direct", "domain_resolver": "cf-dns",
            "tls": {"certificate_path": "/etc/ssl/certs/ca-certificates.crt"}
          }],
          "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "trojan", "tag": "tr1", "server": "tr.test", "server_port": 443,
             "password": "pw", "tls": {"enabled": true, "server_name": "tr.test"}}
          ],
          "route": {
            "default_http_client": "corp-hc",
            "rule_set": [{
              "tag": "rs-corp", "type": "remote", "format": "binary",
              "url": "https://rules.example.test/corp.srs", "http_client": "corp-hc"
            }],
            "rules": [
              {"type": "logical", "mode": "and", "rules": [{"domain_suffix": ["a.test", "b.test"]}, {"domain_keyword": ["foo", "bar"]}], "outbound": "direct"},
              {"rule_set": ["rs-corp"], "outbound": "tr1"}
            ],
            "final": "tr1"
          }
        })json";
        auto ref = provider::refresh_workspace_subscription(
            kInitWs, kGroupedSb, {.subscription_id = "sub_r2", .format = provider::ProviderFormat::singbox_json});
        require(ref.ok, "C-H4 #2 / C-H5 #2 refresh ok");
        require(ref.workspace_json.contains("\"predicate_groups\":"), "C-H4 #2 preserves predicate_groups in Workspace JSON");
        require(!ref.workspace_json.contains("/etc/ssl/certs/ca-certificates.crt") &&
                ref.workspace_json.contains("\"ca_file\":\"\""),
                "C-H5 #2 untrusted refresh strips external http_client ca_file by default");
        provider::WorkspaceRefreshOptions trusted_opts{
            .subscription_id = "sub_r2", .format = provider::ProviderFormat::singbox_json,
            .allow_external_files = true};
        ref = provider::refresh_workspace_subscription(kInitWs, kGroupedSb, trusted_opts);
        require(ref.ok, "C-H5 #2 trusted refresh ok");
        require(ref.workspace_json.contains("\"ca_file\":\"/etc/ssl/certs/ca-certificates.crt\"") &&
                ref.workspace_json.contains("\"domain_resolver\":\"cf-dns\""),
                "C-H5 #2 workspace preserves per-client ca_file and domain_resolver");

        constexpr std::string_view kDiffCaHost = R"json({
          "schema_version": 2, "platform": "desktop-linux",
          "ca_file": "/etc/ssl/host-other-ca.crt",
          "inbounds": [{"tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:7890"}]
        })json";
        auto [res, cfg] = compose_ok(ref.workspace_json, {}, kDiffCaHost);
        auto dir_rule_blk = extract_kdl_block(res.kdl, "- to=\"direct\" {");
        auto first_or = dir_rule_blk.find("or {");
        auto second_or = (first_or != std::string::npos) ? dir_rule_blk.find("or {", first_or + 4) : std::string::npos;
        require(first_or != std::string::npos && second_or != std::string::npos &&
                dir_rule_blk.contains("domain-suffix \"a.test\"") && dir_rule_blk.contains("domain-keyword \"foo\""),
                "C-H4 #2 composed KDL preserves two distinct conjunctive predicate groups (never flattened into single OR)");
        auto hc_blk = extract_kdl_block(res.kdl, "http-clients {");
        require(hc_blk.contains("ca-file \"/etc/ssl/certs/ca-certificates.crt\"") &&
                !hc_blk.contains("host-other-ca.crt") &&
                hc_blk.contains("domain-resolver \"cf-dns\""),
                "C-H5 #2 http-clients emits per-client ca_file & domain_resolver without substituting host CA");

        // C-H4 #2: Refresh fails closed when rule predicate cannot be represented in Workspace v2
        constexpr std::string_view kUnrepSb = R"json({
          "outbounds": [{"type": "direct", "tag": "direct"}],
          "route": {"rules": [{"wifi_ssid": ["Home"], "outbound": "direct"}]}
        })json";
        auto ref_bad = provider::refresh_workspace_subscription(
            kInitWs, kUnrepSb, {.subscription_id = "sub_r2", .format = provider::ProviderFormat::singbox_json});
        require(!ref_bad.ok && !ref_bad.errors.empty(), "C-H4 #2 unrepresentable rule predicate rejects refresh fail-closed");

        // C-H4 #2: Compose quarantines ENTIRE rule when any predicate is unsupported on host or invalid
        constexpr std::string_view kMixedRuleWs = R"json({
          "schema_version": 2,
          "outbounds": [{"id": "o1", "tag": "o1", "kind": "protocol",
            "node": {"protocol": "trojan", "server": "a.test", "port": 443, "password": "p", "tls": {"enabled": true}}}],
          "rule_sets": [{"tag": "rs-ok", "source_type": "local", "format": "srs", "path": "/tmp/ok.srs"}],
          "routing_schemes": [{
            "id": "rs1", "name": "S1", "default_target": "o1",
            "rules": [
              {"id": "r-mixed-plat", "enabled": true, "scope": "routing_only", "target": "direct",
               "desktop_process": ["curl"], "android_packages": ["com.example.app"]},
              {"id": "r-mixed-rs", "enabled": true, "scope": "routing_only", "target": "direct",
               "rule_sets": ["rs-ok", "rs-missing"]}
            ]
          }],
          "active_routing_scheme_id": "rs1"
        })json";
        auto [mr_res, mr_cfg] = compose_ok(kMixedRuleWs);
        require(std::ranges::contains(mr_res.quarantined_rule_ids, std::string("r-mixed-plat")) &&
                std::ranges::contains(mr_res.quarantined_rule_ids, std::string("r-mixed-rs")),
                "C-H4 #2 mixed-platform and partially-invalid rule-set rules are quarantined fail-closed");
        require(!mr_res.kdl.contains("process-name \"curl\"") && !mr_res.kdl.contains("rule-set \"rs-ok\""),
                "C-H4 #2 quarantined rules do not emit partial broadened predicates");

        // C-H5 #1 & #2: Undefined explicit "ruleset-http", relative ca_file, or unknown domain_resolver fail closed
        constexpr std::array<std::string_view, 4> kBadWs{
            R"({"schema_version":2,"outbounds":[{"id":"o1","tag":"o1","kind":"protocol","node":{"protocol":"trojan","server":"a.test","port":443,"password":"p","tls":{"enabled":true}}}],"rule_sets":[{"tag":"rs1","source_type":"remote","format":"srs","url":"https://rules.test/a.srs","http_client":"ruleset-http"}]})",
            R"({"schema_version":2,"outbounds":[{"id":"o1","tag":"o1","kind":"protocol","node":{"protocol":"trojan","server":"a.test","port":443,"password":"p","tls":{"enabled":true}}}],"default_http_client":"ruleset-http","rule_sets":[{"tag":"rs1","source_type":"remote","format":"srs","url":"https://rules.test/a.srs"}]})",
            R"({"schema_version":2,"outbounds":[{"id":"o1","tag":"o1","kind":"protocol","node":{"protocol":"trojan","server":"a.test","port":443,"password":"p","tls":{"enabled":true}}}],"http_clients":[{"tag":"hc","detour_target":"direct","ca_file":"relative/ca.pem"}]})",
            R"({"schema_version":2,"outbounds":[{"id":"o1","tag":"o1","kind":"protocol","node":{"protocol":"trojan","server":"a.test","port":443,"password":"p","tls":{"enabled":true}}}],"http_clients":[{"tag":"hc","detour_target":"direct","domain_resolver":"missing-dns"}]})",
        };
        for (auto wj : kBadWs) {
            auto r = provider::compose_workspace(wj, kHostJson, {});
            require(!r.ok, "C-H5 #1/#2 workspace compose fails closed on undefined explicit client / bad ca_file / missing resolver");
        }
    }

    void test_r2_workspace_ovpn_and_explicit_direct_detour() {
        // C-M2: Workspace single-remote OpenVPN preserves profile transport while honoring per-remote override
        constexpr std::string_view kOvWs = R"({"schema_version":2,"subscriptions":[{"id":"s_ov","name":"OV","kind":"node_list"}]})";
        constexpr std::string_view kSingleOvpn =
            "client\ndev tun\nproto udp\nremote solo.vpn.test 443 tcp\n"
            "<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n";
        auto ov_ref = provider::refresh_workspace_subscription(
            kOvWs, kSingleOvpn, {.subscription_id = "s_ov", .format = provider::ProviderFormat::ovpn});
        require(ov_ref.ok && ov_ref.added_nodes == 1, "C-M2 workspace .ovpn refresh ok");
        auto [ov_res, ov_cfg] = compose_ok(ov_ref.workspace_json);
        auto const* ov = ov_cfg.endpoints.empty() ? nullptr : std::get_if<config::TlsIpEndpoint>(&ov_cfg.endpoints[0].config);
        require(ov && ov->application.library == "module:openvpn", "workspace emitted an OpenVPN client");
        endpoint_options::Profile projected(ov->application);
        require(projected.text("transport") == "udp" && projected.remote_count() == 1 &&
                projected.remote_transport(0) == "tcp",
                "C-M2 workspace single-remote preserves endpoint udp + remote tcp override");

        // C-M4: Workspace rejects empty-prefix pull-filter fail-closed
        constexpr std::string_view kBadPfWs = R"json({
          "schema_version": 2,
          "outbounds": [{
            "id": "ob_ov", "tag": "ob_ov", "kind": "protocol",
            "node": {
              "protocol": "openvpn-client", "server": "vpn.test", "port": 1194,
              "tls": {"enabled": true, "ca_pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"},
              "extra": {"ovpn_pull_filters": [{"action": "ignore", "prefix": ""}]}
            }
          }]
        })json";
        auto bad_pf = provider::compose_workspace(kBadPfWs, kHostJson, {});
        require(!bad_pf.ok, "C-M4 workspace compose rejects empty-prefix pull-filter");

        // C-M13: Explicit "direct" detour across Workspace refresh overrides stale detour & subscription default
        constexpr std::string_view kDetourSeed = R"json({
          "schema_version": 2,
          "subscriptions": [{"id": "sub_d", "name": "D", "kind": "node_list", "default_detour_target": "ob_relay"}],
          "outbounds": [
            {"id": "ob_relay", "tag": "ob_relay", "name": "Relay", "kind": "protocol",
             "node": {"protocol": "trojan", "server": "relay.test", "port": 443, "password": "r", "tls": {"enabled": true, "sni": "relay.test"}}},
            {"id": "ob_edge", "tag": "ob_edge", "name": "Edge", "subscription_id": "sub_d", "kind": "protocol",
             "detour_target": "ob_relay",
             "node": {"protocol": "trojan", "server": "edge.test", "port": 443, "password": "e", "tls": {"enabled": true, "sni": "edge.test"}}}
          ]
        })json";
        constexpr std::string_view kDetourSub = R"json({
          "outbounds": [
            {"type": "direct", "tag": "direct-out"},
            {"type": "trojan", "tag": "Edge", "server": "edge.test", "server_port": 443,
             "password": "e", "detour": "direct-out", "tls": {"enabled": true, "server_name": "edge.test"}},
            {"type": "trojan", "tag": "InheritNode", "server": "inh.test", "server_port": 443,
             "password": "i", "tls": {"enabled": true, "server_name": "inh.test"}}
          ]
        })json";
        auto dref = provider::refresh_workspace_subscription(
            kDetourSeed, kDetourSub, {.subscription_id = "sub_d", .format = provider::ProviderFormat::singbox_json});
        require(dref.ok, "C-M13 detour refresh ok");
        auto [dres, dcfg] = compose_ok(dref.workspace_json);
        require(dref.workspace_json.contains("\"id\":\"ob_edge\"") &&
                dref.workspace_json.contains("\"detour_target\":\"direct\""),
                "C-M13 explicit direct detour persisted on ob_edge instead of stale ob_relay");
        auto edge_blk = extract_kdl_block(dres.kdl, "outbound \"ob_edge\"");
        require(!edge_blk.empty() && !edge_blk.contains("detour \"ob_relay\""),
                "C-M13 ob_edge does not inherit stale ob_relay detour");
        require(dres.kdl.contains("detour \"ob_relay\""),
                "C-M13 node without explicit detour still inherits subscription default_detour_target");
    }

    void test_r2_workspace_sync_custom_kdl_secrets_and_parent_symlink() {
        C1TempDir tmp("nexus-ws-r2-sync");
#if !defined(_WIN32)
        // C-H1: compose_workspace rejects symlinked parent of secrets_dir
        auto real_p = tmp.path / "real-p";
        std::filesystem::create_directories(real_p);
        auto sym_p = tmp.path / "sym-p";
        std::filesystem::create_directory_symlink(real_p, sym_p);
        constexpr std::string_view kSimpleWs = R"json({
          "schema_version": 2,
          "outbounds": [{"id": "o1", "tag": "o1", "kind": "protocol",
            "node": {"protocol": "trojan", "server": "a.test", "port": 443, "password": "pw", "tls": {"enabled": true}}}]
        })json";
        auto sym_comp = provider::compose_workspace(kSimpleWs, kHostJson, {.secrets_dir = (sym_p / "sec").string()});
        require(!sym_comp.ok, "C-H1 compose_workspace rejects symlinked parent secrets_dir");
#endif

        // r2c2 M-12: Encrypted sync bundles managed custom_kdl secrets & restores them into destination secrets_dir
        auto src_sec = tmp.path / "src-sec";
        auto dst_sec = tmp.path / "dst-sec";
        auto ca_w = provider::write_secret_file_memoized(src_sec / "ovpn-sub", "ca-1.secret",
            "-----BEGIN CERTIFICATE-----\nMIIBCgKCAQEAtestCA\n-----END CERTIFICATE-----\n");
        auto pw_w = provider::write_secret_file_memoized(src_sec, "pw-1.secret", "s3cr3t-ovpn-pass");
        require(ca_w.has_value() && pw_w.has_value(), "M-12 source managed secrets created");
        auto ca_path = (src_sec / "ovpn-sub" / "ca-1.secret").string();
        auto pw_path = (src_sec / "pw-1.secret").string();

        std::string ws_sync = std::format(R"json({{
          "schema_version": 2, "revision": 5, "updated_at_ms": 1700000055,
          "outbounds": [{{
            "id": "ob_ov_kdl", "tag": "ob_ov_kdl", "name": "AdvOVPN", "kind": "custom_kdl",
            "custom_kdl": "endpoint \"{{{{tag}}}}\" type=\"openvpn-client\" {{\n  server host=\"vpn.example.test\" port=1194\n  transport \"udp\"\n  authentication {{ username \"alice\"; password-file \"{}\"; }}\n  tls {{\n    ca-file \"{}\"\n  }}\n}}\n"
          }},{{
            "id": "ob_ext_ca", "tag": "ob_ext_ca", "name": "ExtCA", "kind": "custom_kdl",
            "custom_kdl": "outbound \"{{{{tag}}}}\" type=\"trojan\" {{\n  server host=\"tr.example.test\" port=443\n  authentication {{ password-file \"{}\"; }}\n  tls {{ server-name \"tr.example.test\"; ca-file \"/etc/ssl/certs/ca-certificates.crt\"; verify #true; }}\n}}\n"
          }}]
        }})json", pw_path, ca_path, pw_path);

        auto sealed = provider::seal_workspace_sync(ws_sync, "sync-pass-r2", "laptop", src_sec.string());
        require(sealed.ok, "M-12 seal_workspace_sync with managed custom_kdl secrets succeeded");

        // Opening bundled envelope WITHOUT destination secrets_dir must fail closed!
        auto no_dir = provider::open_workspace_sync(sealed.envelope_json, "sync-pass-r2");
        require(!no_dir.ok && !no_dir.errors.empty(), "M-12 open_workspace_sync without secrets_dir fails closed");

        // Opening into fresh destination secrets_dir restores both secrets (deduped) & rewrites KDL
        auto opened = provider::open_workspace_sync(sealed.envelope_json, "sync-pass-r2", dst_sec.string());
        require(opened.ok && opened.restored_secret_files.size() == 2,
                "M-12 open_workspace_sync restores 2 deduplicated secret files into destination secrets_dir");
        require(!opened.workspace_json.contains(src_sec.string()) &&
                opened.workspace_json.contains(dst_sec.string()) &&
                opened.workspace_json.contains("/etc/ssl/certs/ca-certificates.crt"),
                "M-12 restored workspace rewrites managed secrets to dst_sec and preserves external CA");
#if !defined(_WIN32)
        for (auto const& rf : opened.restored_secret_files) {
            struct stat st{};
            require(::stat(rf.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "M-12 restored secret is 0600");
        }
#endif
        // Remove source secrets entirely to prove restored workspace relies ONLY on dst_sec!
        std::filesystem::remove_all(src_sec);
        auto [rt_res, rt_cfg] = compose_ok(opened.workspace_json);
        require(rt_cfg.endpoints.size() == 1 && rt_cfg.tcp_proxy_outbounds.size() == 1,
                "M-12 restored workspace composes and parses cleanly");
        auto const& restored = rt_cfg.tcp_proxy_outbounds.front().config;
        require(restored.plugin && restored.plugin->library == "module:trojan" && restored.plugin->host,
                "M-12 restored stream still selects Trojan");
        auto const& vpn = std::get<config::TlsIpEndpoint>(rt_cfg.endpoints.front().config);
        endpoint_options::Profile vpn_options(vpn.application);
        auto const& password = restored.plugin->host->password_file;
        require(vpn.application.library == "module:openvpn" && !password.empty() &&
                vpn_options.child("authentication").text("password-file") == password &&
                std::filesystem::path(password).parent_path() == dst_sec,
                "M-12 restored protocols share the same relocated password file");

#if !defined(_WIN32)
        // Symlink inside secrets_dir referenced by custom_kdl MUST be rejected during seal
        auto evil_sec = tmp.path / "evil-sec";
        std::filesystem::create_directories(evil_sec);
        auto outside = tmp.path / "outside.secret";
        { std::ofstream(outside) << "host-secret"; }
        auto link_p = evil_sec / "stolen.secret";
        std::filesystem::create_symlink(outside, link_p);
        std::string evil_ws = std::format(R"json({{
          "schema_version": 2,
          "outbounds": [{{
            "id": "ob_evil", "tag": "ob_evil", "kind": "custom_kdl",
            "custom_kdl": "outbound \"{{{{tag}}}}\" type=\"trojan\" {{\n  server host=\"a.test\" port=443\n  authentication {{ password-file \"{}\"; }}\n}}\n"
          }}]
        }})json", link_p.string());
        auto bad_seal = provider::seal_workspace_sync(evil_ws, "sync-pass-r2", "laptop", evil_sec.string());
        require(!bad_seal.ok, "M-12 seal_workspace_sync rejects symlink secret inside secrets_dir");
#endif
    }
}
