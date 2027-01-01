#pragma once
#include "endpoint_options.hpp"
// Pass C1 Codex Audit Workspace v2 regression tests (C-H5, C-M2, C-M4..C-M8, C-M13, C-M14).

namespace {
    struct C1TempDir {
        std::filesystem::path path;
        explicit C1TempDir(std::string_view pfx) {
            auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
            path = std::filesystem::temp_directory_path() / (std::string(pfx) + "-" + std::to_string(stamp));
            std::filesystem::create_directories(path);
        }
        ~C1TempDir() {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    };

    auto extract_kdl_block(std::string_view kdl, std::string_view header) -> std::string {
        auto pos = kdl.find(header);
        if (pos == std::string_view::npos) return {};
        int depth = 0;
        std::size_t i = pos;
        for (; i < kdl.size(); ++i) {
            if (kdl[i] == '{') ++depth;
            else if (kdl[i] == '}') {
                if (--depth == 0) return std::string(kdl.substr(pos, i - pos + 1));
            }
        }
        return {};
    }

    void test_c1_workspace_http_clients_and_direct_alias() {
        // C-H5 & C-M13: Workspace v2 persists & resolves named http_clients + direct alias
        constexpr std::string_view kInitWs = R"json({
          "schema_version": 2,
          "subscriptions": [{"id": "sub_sb", "name": "CorpSB", "kind": "full_config"}],
          "routing_schemes": [{"id": "rs_empty", "name": "Empty", "default_target": "grp_proxy"}]
        })json";
        constexpr std::string_view kSbPayload = R"json({
          "outbounds": [
            {"type": "direct", "tag": "direct-out"},
            {"type": "trojan", "tag": "tr-node", "server": "tr.example.test", "server_port": 443,
             "password": "pw1", "tls": {"enabled": true, "server_name": "tr.example.test"}},
            {"type": "selector", "tag": "ManualSel", "outbounds": ["tr-node", "direct-out"], "default": "tr-node"}
          ],
          "http_clients": [
            {"tag": "proxy-hc", "detour": "ManualSel"},
            {"tag": "direct-hc", "detour": "direct-out"}
          ],
          "route": {
            "default_http_client": "proxy-hc",
            "rule_set": [
              {"tag": "corp-rs", "type": "remote", "format": "binary",
               "url": "https://rules.example.test/corp.srs", "http_client": "proxy-hc"}
            ],
            "rules": [
              {"rule_set": ["corp-rs"], "outbound": "direct-out"}
            ],
            "final": "ManualSel"
          }
        })json";
        auto ref = provider::refresh_workspace_subscription(
            kInitWs, kSbPayload, {.subscription_id = "sub_sb", .format = provider::ProviderFormat::singbox_json});
        require(ref.ok, "C-H5/C-M13 full_config refresh succeeded");
        require(ref.workspace_json.contains("\"http_clients\":") && ref.workspace_json.contains("\"proxy-hc\""),
                "C-H5 workspace persists http_clients");

        constexpr std::string_view kCaHost = R"json({
          "schema_version": 2, "platform": "desktop-linux", "log_level": "info",
          "ca_file": "/etc/ssl/certs/ca-certificates.crt",
          "inbounds": [{"tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:7890"}]
        })json";
        auto [res_a, cfg_a] = compose_ok(ref.workspace_json, {}, kCaHost);
        auto hc_block_a = extract_kdl_block(res_a.kdl, "http-clients {");
        require(hc_block_a.contains("default \"proxy-hc\"") && hc_block_a.contains("\"proxy-hc\" {") &&
                !hc_block_a.contains("\"proxy-hc\" {\n    outbound \"direct\""),
                "C-H5 proxy-hc uses resolved selector outbound, not forced direct");
        require(hc_block_a.contains("\"direct-hc\" {\n    outbound \"direct\""),
                "C-M13 direct-out alias resolves to direct in http-client");

        // Switch active_routing_scheme_id -> http-clients {} remains byte-identical
        auto ws_b = ref.workspace_json;
        auto pos = ws_b.find("\"active_routing_scheme_id\":\"");
        require(pos != std::string::npos, "active_routing_scheme_id present");
        auto end = ws_b.find('"', pos + 28);
        ws_b.replace(pos + 28, end - (pos + 28), "rs_empty");
        auto [res_b, cfg_b] = compose_ok(ws_b, {}, kCaHost);
        auto hc_block_b = extract_kdl_block(res_b.kdl, "http-clients {");
        require(hc_block_a == hc_block_b, "C-H5 http-clients {} byte-identical across routing scheme switch");

        // Fail closed on missing/block/non-manual-group http_client detour & undefined rule_set http_client
        constexpr std::array<std::string_view, 4> kBadWs{
            R"({"schema_version":2,"outbounds":[{"id":"o1","tag":"o1","kind":"protocol","node":{"protocol":"trojan","server":"a.test","port":443,"password":"p","tls":{"enabled":true}}}],"http_clients":[{"tag":"hc","detour_target":"o_missing"}]})",
            R"({"schema_version":2,"outbounds":[{"id":"o1","tag":"o1","kind":"protocol","node":{"protocol":"trojan","server":"a.test","port":443,"password":"p","tls":{"enabled":true}}}],"http_clients":[{"tag":"hc","detour_target":"block"}]})",
            R"({"schema_version":2,"outbounds":[{"id":"o1","tag":"o1","kind":"protocol","node":{"protocol":"trojan","server":"a.test","port":443,"password":"p","tls":{"enabled":true}}}],"groups":[{"id":"g1","tag":"g1","mode":"url-test","static_members":["o1"]}],"http_clients":[{"tag":"hc","detour_target":"g1"}]})",
            R"({"schema_version":2,"outbounds":[{"id":"o1","tag":"o1","kind":"protocol","node":{"protocol":"trojan","server":"a.test","port":443,"password":"p","tls":{"enabled":true}}}],"rule_sets":[{"tag":"rs1","source_type":"remote","format":"srs","url":"https://rules.test/a.srs","http_client":"undef-hc"}]})",
        };
        for (auto wj : kBadWs) {
            auto r = provider::compose_workspace(wj, kCaHost, {});
            require(!r.ok, "C-H5 workspace compose must fail closed on invalid http_client");
        }
    }

    void test_c1_workspace_ovpn_wg_tailscale_roundtrip() {
        // C-M2, C-M4: OpenVPN per-remote proto + remote-random + reneg-bytes/pkts + pull-filter round-trip
        constexpr std::string_view kOvpnWs = R"({"schema_version":2,"subscriptions":[{"id":"sub_ov","name":"OV","kind":"node_list"}]})";
        constexpr std::string_view kOvpnBody =
            "client\ndev tun\nproto udp\nremote a.ovpn.test 443 tcp\nremote b.ovpn.test 1194\n"
            "remote-random\nreneg-bytes 4194304\nreneg-pkts 12000\nping-restart 65536\n"
            "pull-filter accept \"route 10.0.\"\npull-filter reject \"redirect-gateway\"\n"
            "<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n";
        auto ref = provider::refresh_workspace_subscription(
            kOvpnWs, kOvpnBody, {.subscription_id = "sub_ov", .format = provider::ProviderFormat::ovpn});
        require(ref.ok && ref.added_nodes == 1, "C-M2/C-M4 .ovpn refresh ok");
        auto [ov_res, ov_cfg] = compose_ok(ref.workspace_json);
        require(ov_cfg.endpoints.size() == 1, "C-M4 1 ovpn endpoint");
        auto const* ov = std::get_if<config::OpenVpnClientEndpoint>(&ov_cfg.endpoints[0].config);
        require(ov && ov->application.library == "builtin:openvpn", "OpenVPN client plugin");
        endpoint_options::Profile profile(ov->application);
        require(profile.text("transport") == "udp" &&
                profile.remote_count() == 2 && profile.remote_transport(0) == "tcp" &&
                profile.remote_transport(1).empty() && profile.enabled("remote-random") &&
                profile.number("keepalive") == 10 && profile.number("keepalive", 1) == 65536 &&
                profile.number("reneg-bytes") == 4194304ull && profile.number("reneg-pkts") == 12000ull &&
                profile.count("pull-filter") == 2,
                "C-M2/C-M4 OpenVPN multi-remote + remote-random + reneg + pull-filter preserved");

        // Tagged sing-box peers become individually routable endpoints. Only
        // native Workspace peers use CIDRs for per-peer forwarding and ACLs.
        constexpr std::string_view kWgSubWs = R"({"schema_version":2,"subscriptions":[{"id":"sub_wg","name":"WG","kind":"node_list"}]})";
        constexpr std::string_view kWgMultiJson = R"json({
          "endpoints": [{
            "type": "wireguard", "tag": "wg-mp", "mtu": 1380,
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "address": ["10.7.0.2/32"],
            "peers": [
              {"tag":"first","address":"198.51.100.1","port":51820,"public_key":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
               "persistent_keepalive_interval":25,"reserved":[1,2,3]},
              {"tag":"second","address":"198.51.100.2","port":51821,"public_key":"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
               "persistent_keepalive_interval":30}
            ]
          }],"outbounds":[{"type":"selector","tag":"wg-choice","outbounds":["wg-mp",{"tag":"wg-mp","peer":"second"}]}]
        })json";
        auto wg_ref = provider::refresh_workspace_subscription(
            kWgSubWs, kWgMultiJson, {.subscription_id = "sub_wg", .format = provider::ProviderFormat::singbox_json});
        require(wg_ref.ok && wg_ref.added_nodes == 2, "WireGuard tagged peer refresh");
        auto [wg_res, wg_cfg] = compose_ok(wg_ref.workspace_json);
        auto reserved = [](auto const& options) {
            return options.arity("reserved") == 3 && options.number("reserved") == 1 &&
                options.number("reserved", 1) == 2 && options.number("reserved", 2) == 3;
        };
        bool main_peer = false, other_peer = false;
        for (auto const& ep : wg_cfg.endpoints) {
            if (auto* wg = std::get_if<config::WireGuardEndpoint>(&ep.config)) {
                endpoint_options::Profile options(wg->application);
                main_peer |= wg->port == 51820 && options.number("keepalive-s") == 25 && reserved(options);
                other_peer |= wg->port == 51821 && options.number("keepalive-s") == 30 && !options.count("reserved");
            }
        }
        require(main_peer && other_peer, "WireGuard tagged peer settings remain distinct");
        auto [native_result, native_cfg] = compose_ok(R"json({
          "schema_version":2,"outbounds":[{"id":"wg","tag":"wg","name":"wg","kind":"protocol","node":{
            "protocol":"wireguard","server":"198.51.100.1","port":51820,"password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "extra":{"wg_local_addresses":["10.7.0.2/32"],"wg_listen_port":51822,"wg_peers":[
              {"server":"198.51.100.1","port":51820,"public_key":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
               "allowed_ips":["10.7.0.0/24"],"keepalive_s":25,"reserved":"1,2,3"},
              {"server":"198.51.100.2","port":51821,"public_key":"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
               "allowed_ips":["10.8.0.0/24"],"keepalive_s":30}]}
          }}]})json");
        auto const* wg = native_cfg.endpoints.empty() ? nullptr : std::get_if<config::WireGuardEndpoint>(&native_cfg.endpoints[0].config);
        require(wg && wg->peers.size() == 2 && wg->tcp_options.binding.udp_bind_port == 51822,
                "WireGuard native peer transport");
        endpoint_options::Profile options(wg->application);
        auto peers = options.child("peers");
        auto first = peers.child("peer"), second = peers.child("peer", 1);
        require(peers.count("peer") == 2 && first.number("keepalive-s") == 25 && reserved(first) &&
                first.text("allowed-ips") == "10.7.0.0/24" && second.number("keepalive-s") == 30 &&
                wg->peers[1].port == 51821 && second.arity("allowed-ips") == 1 && second.text("allowed-ips") == "10.8.0.0/24",
                "WireGuard native peer ACLs preserved in Workspace v2");

        // C-M6: Tailscale explicit exit-node-allow-lan-access #false
        constexpr std::string_view kTsWs = R"json({
          "schema_version": 2,
          "outbounds": [{
            "id": "ob_ts", "tag": "ob_ts", "name": "TS", "kind": "protocol",
            "node": {"protocol": "tailscale", "extra": {"ts_hostname": "box", "ts_exit_node_allow_lan": false}}
          }]
        })json";
        auto [ts_res, ts_cfg] = compose_ok(kTsWs);
        require(ts_res.kdl.contains("exit-node-allow-lan-access #false"), "C-M6 emits explicit #false");
        auto const* ts = ts_cfg.endpoints.empty() ? nullptr : std::get_if<config::TailscaleEndpoint>(&ts_cfg.endpoints[0].config);
        require(ts && !ts->exit_node_allow_lan_access, "C-M6 parsed tailscale allow-lan is false");
    }

    void test_c1_secret_rollback_and_apple_schema_and_kdl_escape() {
        // C-M7: Per-node secret rollback evicts memoized cache so next node recreates shared secret file
        C1TempDir tmp("nexus-ws-c1-rollback");
        constexpr std::string_view kRollbackWs = R"json({
          "schema_version": 2,
          "outbounds": [
            {"id": "ob_bad", "tag": "ob_bad", "name": "BadPin", "kind": "protocol",
             "node": {"protocol": "trojan", "server": "bad.test", "port": 443, "password": "shared-secret-value",
                      "tls": {"enabled": true, "sni": "bad.test", "cert_sha256": ["not-valid-hex"]}}},
            {"id": "ob_good", "tag": "ob_good", "name": "GoodNode", "kind": "protocol",
             "node": {"protocol": "trojan", "server": "good.test", "port": 443, "password": "shared-secret-value",
                      "tls": {"enabled": true, "sni": "good.test"}}}
          ],
          "groups": [{"id": "grp_proxy", "tag": "proxy", "name": "Proxy", "mode": "selector", "static_members": ["ob_bad", "ob_good"]}]
        })json";
        provider::WorkspaceComposeOptions copts{};
        copts.secrets_dir = (tmp.path / "sec").string();
        auto rb = provider::compose_workspace(kRollbackWs, kHostJson, copts);
        require(rb.ok && rb.emitted_outbound_tags == std::vector<std::string>{"ob_good"}, "C-M7 ob_good emitted after ob_bad rollback");
        require(!rb.secret_files.empty() && std::filesystem::is_regular_file(rb.secret_files.front()),
                "C-M7 shared secret file exists on disk after earlier node rollback");

        // C-M14 + C-M8: Apple extra settings + KDL 2.0 control/bidi display name escaping
        constexpr std::string_view kAppleWs = R"json({
          "schema_version": 2,
          "outbounds": [
            {"id": "ob_wg1", "tag": "ob_wg1", "name": "WG\u0001\u001b\u202eBidi", "kind": "protocol",
             "node": {"protocol": "wireguard", "server": "198.51.100.1", "port": 51820,
                      "password": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                      "extra": {"wg_peer_public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                                "wg_local_addresses": ["10.9.0.2/32"], "wg_keepalive_s": 25,
                                "endpoint_on_demand": true, "l3_idle_timeout_s": 300}}},
            {"id": "ob_mq1", "tag": "ob_mq1", "name": "MQ", "kind": "protocol",
             "node": {"protocol": "masque-client", "server": "mq.example.test", "port": 443, "password": "tok",
                      "tls": {"enabled": true, "sni": "mq.example.test", "alpn": ["h3"]},
                      "extra": {"masque_authority": "mq.example.test", "masque_version": 3,
                                "masque_disable_version_fallback": true, "masque_local_addresses": ["10.90.0.2/32"],
                                "endpoint_on_demand": true, "l3_idle_timeout_s": 180}}},
            {"id": "ob_sn4", "tag": "ob_sn4", "name": "Snell4\u2028\u202eBidi", "kind": "protocol",
             "node": {"protocol": "snell", "server": "sn.example.test", "port": 8388, "password": "psk",
                      "extra": {"snell_version": 4, "snell_obfs": "http", "snell_obfs_host": "cdn.test",
                                "snell_obfs_uri": "/v4-custom"}}},
            {"id": "ob_oc_esc", "tag": "ob_oc_esc", "name": "OC", "kind": "protocol",
             "node": {"protocol": "openconnect", "server": "oc.example.test", "port": 443,
                      "username": "u", "password": "p", "tls": {"enabled": true, "sni": "oc.example.test"},
                      "extra": {"oc_user_agent": "UA\u0001\u001b\u007f\u202e"}}}
          ]
        })json";
        auto [ap_res, ap_cfg] = compose_ok(kAppleWs);
        require(ap_res.kdl.contains("\\u{2028}\\u{202e}") && ap_res.kdl.contains("\\u{1}\\u{1b}\\u{7f}\\u{202e}"),
                "C-M8 workspace KDL escapes C0, DEL, line-sep and bidi controls");
        require(ap_cfg.endpoints.size() == 3 && ap_cfg.tcp_proxy_outbounds.size() == 1, "C-M14 emitted all Apple nodes");
        auto const* wg1 = std::get_if<config::WireGuardEndpoint>(&ap_cfg.endpoints[0].config);
        auto const* mq1 = std::get_if<config::Http3ClientEndpoint>(&ap_cfg.endpoints[1].config);
        require(wg1 && endpoint_options::Profile(wg1->application).number("keepalive-s") == 25 &&
                wg1->l3.on_demand && wg1->l3.idle_timeout_s == 300,
                "C-M14 WireGuard keepalive and idle timeout parsed");
        require(mq1 && endpoint_options::Profile(mq1->application).enabled("disable-version-fallback") &&
                mq1->l3.on_demand && mq1->l3.idle_timeout_s == 180,
                "C-M14 masque_disable_version_fallback + l3 options parsed");
        auto const& snell = ap_cfg.tcp_proxy_outbounds[0].config.plugin;
        require(snell && snell->library == "builtin:snell" && endpoint_options::Profile(*snell).text("obfs-uri") == "/v4-custom",
                "C-M14 snell_obfs_uri parsed");

        // Share round-trip preserves Apple settings
        auto exp = provider::export_workspace_share(kAppleWs, {"ob_wg1", "ob_mq1", "ob_sn4"});
        require(exp.ok && exp.exported_count == 3, "C-M14 share export ok");
        auto imp = provider::import_workspace_share(R"({"schema_version":2,"outbounds":[]})", exp.uri);
        require(imp.ok && imp.imported_ids.size() == 3, "C-M14 share import ok");
        auto [rt_res, rt_cfg] = compose_ok(imp.workspace_json);
        require(rt_res.kdl.contains("keepalive-s 25") && rt_res.kdl.contains("disable-version-fallback #true") &&
                rt_res.kdl.contains("obfs-uri \"/v4-custom\"") && rt_res.kdl.contains("on-demand #true") &&
                rt_res.kdl.contains("idle-timeout-s 300"),
                "C-M14 share round-trip preserves Apple fields");

        // Out-of-range l3_idle_timeout_s fails closed
        constexpr std::string_view kBadL3 = R"json({
          "schema_version": 2,
          "outbounds": [{"id": "ob_badl3", "tag": "ob_badl3", "kind": "protocol",
                         "node": {"protocol": "tailscale", "extra": {"l3_idle_timeout_s": 5}}}]
        })json";
        auto bad_l3 = provider::compose_workspace(kBadL3, kHostJson, {});
        require(!bad_l3.ok, "C-M14 rejects l3_idle_timeout_s < 10");
    }
}
