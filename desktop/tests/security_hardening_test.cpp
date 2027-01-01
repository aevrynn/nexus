#ifndef _WIN32
#include <sys/stat.h>
#endif

import std;
import provider;
import desktop.client_db;
import desktop.control_config;
import desktop.desktop_host_config;
import desktop.mini_json;
import desktop.paths;
import desktop.share_link;
import desktop.telemetry_store;
import desktop.workspace_composer;
import desktop.workspace_edit;
import desktop.workspace_models;
import desktop.workspace_persistence;
import desktop.workspace_staging;
import desktop.workspace_store;

namespace {
    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) throw std::runtime_error(std::string(msg));
    }

    auto make_temp_dir(std::string_view suffix) -> std::filesystem::path {
        auto dir = std::filesystem::temp_directory_path() / ("nexus-r2c2-test-" + std::string(suffix));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
        return dir;
    }

    // H-6 & M-11: Core Workspace v2 structured codec parity (JSON + SQLite + node edit preservation).
    auto test_h6_m11_structured_codec_sqlite_and_edit_parity() -> void {
        auto dir = make_temp_dir("codec-parity");
        constexpr std::uint64_t kHugeBytes = 10000000000000000000ULL; // > INT64_MAX
        constexpr std::uint64_t kRenegPkts = 5000000000ULL;

        std::string const core_ws_json =
            R"({"schema_version":2,"revision":11,"updated_at_ms":1765000000000,)"
            R"("active_config_mode":"workspace","active_routing_scheme_id":"rs_default",)"
            R"("outbounds":[)"
            R"({"id":"ob-wg-multi","tag":"ob_wg_multi","name":"WG Multi Peer","subscription_id":"sub-corp","kind":"protocol",)"
            R"("node":{"protocol":"wireguard","server":"wg1.example.net","port":51820,"password":"priv-key-base64",)"
            R"("extra":{"wg_peer_public_key":"pub-1","wg_preshared_key":"psk-1","wg_local_addresses":["10.7.0.2/32","fd00:7::2/128"],)"
            R"("wg_reserved":"1,2,3","wg_mtu":1380,"wg_keepalive_s":25,"wg_listen_port":51821,)"
            R"("wg_peers":[)"
            R"({"server":"wg1.example.net","port":51820,"public_key":"pub-1","preshared_key":"psk-1","allowed_ips":["10.7.0.0/24","192.168.50.0/24"],"reserved":"1,2,3","keepalive_s":25},)"
            R"({"server":"wg2.example.net","port":51822,"public_key":"pub-2","preshared_key":"psk-2","allowed_ips":["0.0.0.0/0","::/0"],"reserved":"4,5,6","keepalive_s":30}],)"
            R"("l3_idle_timeout_s":180}}},)"
            R"({"id":"ob-ovpn-adv","tag":"ob_ovpn_adv","name":"Corp OpenVPN","subscription_id":"sub-corp","kind":"protocol",)"
            R"("node":{"protocol":"openvpn-client","server":"vpn1.example.net","port":1194,"username":"alice","password":"pw",)"
            R"("tls":{"enabled":true,"sni":"vpn1.example.net","ca_pem":"-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----"},)"
            R"("extra":{"ovpn_transport":"udp","ovpn_cipher":"AES-256-GCM","ovpn_remotes":["vpn1.example.net:1194","vpn2.example.net:443/tcp"],)"
            R"("ovpn_remote_random":true,"ovpn_keepalive_timeout_s":86400,"ovpn_reneg_sec":3600,"ovpn_reneg_bytes":10000000000000000000,"ovpn_reneg_pkts":5000000000,)"
            R"("ovpn_pull_filters":[{"action":"reject","prefix":"redirect-gateway"},{"action":"ignore","prefix":"dhcp-option DNS"},{"action":"accept","prefix":"route 10.20.0.0"}]}}},)"
            R"({"id":"ob-snell-masque","tag":"ob_snell_masque","name":"Snell Plus","subscription_id":"manual","kind":"protocol",)"
            R"("node":{"protocol":"snell","server":"sn.example.net","port":6160,"password":"psk",)"
            R"("extra":{"snell_version":4,"snell_userkey":" key with spaces ","snell_reuse":true,"snell_udp":false,)"
            R"("snell_obfs":"http","snell_obfs_host":"cdn.example.net","snell_obfs_uri":"/static/app.js","masque_disable_version_fallback":true}}}],)"
            R"("rule_sets":[{"tag":"corp-domains","source_type":"remote","format":"srs","url":"https://rules.example.net/corp.srs","http_client":"sub-http","source_subscription_id":"sub-corp","update_interval_ms":7200000}],)"
            R"("http_clients":[{"tag":"sub-http","detour_target":"grp_proxy","domain_resolver":"dns-direct","ca_file":"/etc/ssl/certs/ca-certificates.crt","source_subscription_id":"sub-corp"},)"
            R"({"tag":"direct-http","domain_resolver":"dns-direct"}],)"
            R"("default_http_client":"sub-http"})";

        auto parsed = desktop::workspace_from_json(core_ws_json);
        expect(parsed.has_value(), "workspace_from_json decodes full Core Workspace v2 payload");

        auto check_doc = [&](desktop::WorkspaceDocument const& d, std::string_view stage) {
            expect(d.outbounds.size() == 3, std::string(stage) + ": 3 outbounds");
            auto const& wg = d.outbounds[0].node.extra;
            expect(wg.wg_listen_port == 51821 && wg.wg_keepalive_s == 25,
                std::string(stage) + ": wg_listen_port & wg_keepalive_s preserved");
            expect(wg.wg_peers.size() == 2 &&
                   wg.wg_peers[0].server == "wg1.example.net" && wg.wg_peers[0].port == 51820 &&
                   wg.wg_peers[0].public_key == "pub-1" && wg.wg_peers[0].preshared_key == "psk-1" &&
                   wg.wg_peers[0].allowed_ips.size() == 2 && wg.wg_peers[0].allowed_ips[1] == "192.168.50.0/24" &&
                   wg.wg_peers[0].reserved == "1,2,3" && wg.wg_peers[0].keepalive_s == 25 &&
                   wg.wg_peers[1].server == "wg2.example.net" && wg.wg_peers[1].port == 51822 &&
                   wg.wg_peers[1].public_key == "pub-2" && wg.wg_peers[1].preshared_key == "psk-2" &&
                   wg.wg_peers[1].allowed_ips.size() == 2 && wg.wg_peers[1].reserved == "4,5,6" &&
                   wg.wg_peers[1].keepalive_s == 30,
                std::string(stage) + ": wg_peers[] all fields preserved");
            expect(wg.l3_idle_timeout_s == 180,
                std::string(stage) + ": l3_idle_timeout_s preserved");

            auto const& ov = d.outbounds[1].node.extra;
            expect(ov.ovpn_keepalive_timeout_s == 86400, std::string(stage) + " preserves the 24h OpenVPN timeout");
            expect(ov.ovpn_remote_random && ov.ovpn_reneg_bytes == kHugeBytes && ov.ovpn_reneg_pkts == kRenegPkts,
                std::string(stage) + ": ovpn_remote_random, uint64 ovpn_reneg_bytes (>INT64_MAX), ovpn_reneg_pkts preserved");
            expect(ov.ovpn_pull_filters.size() == 3 &&
                   ov.ovpn_pull_filters[0] == desktop::OvpnPullFilter{"reject", "redirect-gateway"} &&
                   ov.ovpn_pull_filters[1] == desktop::OvpnPullFilter{"ignore", "dhcp-option DNS"} &&
                   ov.ovpn_pull_filters[2] == desktop::OvpnPullFilter{"accept", "route 10.20.0.0"},
                std::string(stage) + ": ovpn_pull_filters[] preserved");

            auto const& sn = d.outbounds[2].node.extra;
            expect(sn.snell_version == 4 && sn.snell_userkey == " key with spaces " && sn.snell_reuse && !sn.snell_udp,
                std::string(stage) + " preserves Snell v4 credentials, reuse and TCP-only mode");
            expect(!wg.snell_reuse && wg.snell_udp, "missing Snell options default to no reuse and UDP enabled");
            expect(sn.snell_obfs_uri == "/static/app.js" && sn.masque_disable_version_fallback,
                std::string(stage) + ": snell_obfs_uri & masque_disable_version_fallback preserved");

            expect(d.default_http_client == "sub-http" && d.http_clients.size() == 2 &&
                   d.http_clients[0].tag == "sub-http" && d.http_clients[0].detour_target == "grp_proxy" &&
                   d.http_clients[0].domain_resolver == "dns-direct" &&
                   d.http_clients[0].ca_file == "/etc/ssl/certs/ca-certificates.crt" &&
                   d.http_clients[0].source_subscription_id == "sub-corp" &&
                   d.http_clients[1].tag == "direct-http" && d.http_clients[1].detour_target == "direct",
                std::string(stage) + ": top-level http_clients[] and default_http_client preserved");
        };

        check_doc(*parsed, "initial JSON decode");

        auto re_json = desktop::workspace_to_json(*parsed);
        expect(re_json.contains("\"wg_listen_port\"") && re_json.contains("\"wg_peers\"") &&
               re_json.contains("\"ovpn_pull_filters\"") && re_json.contains("\"ovpn_remote_random\"") &&
               re_json.contains("\"ovpn_reneg_bytes\": 10000000000000000000") &&
               re_json.contains("\"http_clients\"") && re_json.contains("\"default_http_client\""),
            "workspace_to_json emits exact Core v2 field names and uint64 values");
        auto rt_json = desktop::workspace_from_json(re_json);
        expect(rt_json.has_value(), "workspace_from_json round-trips re-encoded JSON");
        check_doc(*rt_json, "JSON round-trip");

        auto db = desktop::ClientDatabase::open(dir / "nexus-client.db");
        expect(db.has_value(), "open SQLite db");
        expect(db->save_workspace(*rt_json).has_value(), "save_workspace persists H-6 & M-11 fields");
        auto from_db = db->load_workspace();
        expect(from_db.has_value(), "load_workspace succeeds");
        check_doc(*from_db, "SQLite save/load round-trip");

        auto wg_payload = db->load_outbound_payload("ob-wg-multi");
        expect(wg_payload.has_value() && wg_payload->has_value() &&
               (**wg_payload).node.extra.wg_peers.size() == 2 && (**wg_payload).node.extra.wg_listen_port == 51821,
            "load_outbound_payload preserves wg_peers & wg_listen_port");

        desktop::TelemetryStoreData tel{};
        auto host_json = desktop::desktop_host_to_nonsecret_json(desktop::make_default_desktop_host_config(dir, "/run/nexus.sock"));
        expect(db->commit_pull_state_atomic(*rt_json, "desktop_host", host_json, tel).has_value(),
            "commit_pull_state_atomic persists http_clients & default_http_client");
        auto from_pull_db = db->load_workspace();
        expect(from_pull_db.has_value(), "load_workspace after commit_pull_state_atomic");
        check_doc(*from_pull_db, "SQLite atomic pull commit round-trip");

        // Editing a node in Desktop MUST preserve all non-form NodeExtraConfig fields.
        std::unordered_set<std::string> ids{"ob-wg-multi", "ob-ovpn-adv", "ob-snell-masque"};
        auto snell_item = from_db->outbounds[2];
        desktop_ui_helpers::OutboundFormDraft snell_edit{};
        snell_edit.edit_id = snell_item.id;
        snell_edit.proto = "snell";
        snell_edit.tag = "Snell renamed";
        snell_edit.host = snell_item.node.server;
        snell_edit.port = std::to_string(snell_item.node.port);
        snell_edit.secret = snell_item.node.password;
        snell_edit.snell_userkey = snell_item.node.extra.snell_userkey;
        for (auto version : {4, 6, 4}) {
            snell_edit.snell_ver = version;
            expect(desktop_ui_helpers::apply_outbound_form_edit(snell_item, snell_edit, ids, 3).has_value(),
                   "edit Snell version");
            auto const& extra = snell_item.node.extra;
            expect(extra.snell_version == version && extra.snell_userkey == " key with spaces " &&
                   extra.snell_reuse && !extra.snell_udp, "form edits preserve hidden Snell settings");
        }
        auto wg_item = from_db->outbounds[0];
        desktop_ui_helpers::OutboundFormDraft wg_edit{};
        wg_edit.edit_id = wg_item.id; wg_edit.sub_id = wg_item.subscription_id; wg_edit.proto = "wireguard";
        wg_edit.tag = "WG Multi Peer Renamed"; wg_edit.host = "wg1.example.net"; wg_edit.port = "51820";
        wg_edit.secret = "priv-key-base64"; wg_edit.wg_peer_pbk = "pub-1"; wg_edit.wg_psk = "psk-1";
        wg_edit.wg_local_cidr = "10.7.0.2/32, fd00:7::2/128"; wg_edit.wg_reserved = "1,2,3"; wg_edit.wg_mtu = "1400";
        expect(desktop_ui_helpers::apply_outbound_form_edit(wg_item, wg_edit, ids, 3).has_value(),
            "apply_outbound_form_edit succeeds on multi-peer WireGuard node");
        expect(wg_item.name == "WG Multi Peer Renamed" && wg_item.node.extra.wg_mtu == 1400 &&
               wg_item.node.extra.wg_listen_port == 51821 && wg_item.node.extra.wg_keepalive_s == 25 &&
               wg_item.node.extra.wg_peers.size() == 2 && wg_item.node.extra.wg_peers[1].port == 51822 &&
               wg_item.node.extra.l3_idle_timeout_s == 180,
            "H-6: editing WireGuard node preserves wg_listen_port, wg_keepalive_s, wg_peers, and L3 options");

        auto ov_item = from_db->outbounds[1];
        desktop_ui_helpers::OutboundFormDraft ov_edit{};
        ov_edit.edit_id = ov_item.id; ov_edit.sub_id = ov_item.subscription_id; ov_edit.proto = "openvpn-client";
        ov_edit.tag = "Corp OpenVPN Edited"; ov_edit.host = "vpn1.example.net"; ov_edit.port = "1194";
        ov_edit.username = "alice"; ov_edit.secret = "pw"; ov_edit.ovpn_transport = "udp"; ov_edit.ovpn_cipher = "AES-256-GCM";
        expect(desktop_ui_helpers::apply_outbound_form_edit(ov_item, ov_edit, ids, 3).has_value(),
            "apply_outbound_form_edit succeeds on structured OpenVPN node");
        expect(ov_item.name == "Corp OpenVPN Edited" && ov_item.node.extra.ovpn_remote_random &&
               ov_item.node.extra.ovpn_keepalive_timeout_s == 86400 &&
               ov_item.node.extra.ovpn_reneg_bytes == kHugeBytes && ov_item.node.extra.ovpn_reneg_pkts == kRenegPkts &&
               ov_item.node.extra.ovpn_pull_filters.size() == 3 &&
               ov_item.node.extra.ovpn_pull_filters[0].action == "reject",
            "H-6: editing OpenVPN node preserves ovpn_remote_random, ovpn_reneg_bytes/pkts, and ovpn_pull_filters");

        constexpr std::string_view advanced =
            "client\ndev tun\nremote vpn.example.net 1194 udp\nremote-random\n"
            "reneg-bytes 4096\nreneg-pkts 2048\npull-filter reject \"route 0.0.0.0\"\n"
            "<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n";
        auto profile = dir / "advanced.ovpn";
        std::ofstream(profile, std::ios::binary) << advanced;
        auto text = desktop::read_ovpn_file(profile);
        expect(text && *text == advanced, "bounded profile read preserves content");
        auto converted = desktop::convert_ovpn(*text, dir / "secrets");
        if (!converted) expect(false, converted.error());
        expect(converted && converted->outbounds.size() == 1, "advanced OpenVPN import");
        auto const& ovpn = converted->outbounds.front();
        expect(ovpn.kind == "custom_kdl" && ovpn.custom_kdl.contains("route 0.0.0.0") &&
               ovpn.custom_kdl.contains("4096") && ovpn.custom_kdl.contains("2048") &&
               !ovpn.custom_kdl.contains("MIIB"), "lossless OpenVPN import retains advanced options");
        auto json = provider::convert_config_to_nodes_json(advanced, {
            .format = provider::ProviderFormat::ovpn, .secrets_dir = (dir / "secrets").string(),
        });
        expect(json && json->second == converted->warnings, "desktop and CLI import warnings agree");
        auto cli = desktop::json_parse(json->first);
        expect(cli && cli->is_object(), "CLI emits valid node JSON");
        auto const* nodes = desktop::json_find(std::get<desktop::JsonObject>(cli->data), "nodes");
        expect(nodes && nodes->is_array() && std::get<desktop::JsonArray>(nodes->data).size() == 1, "one CLI node");
        auto const& first = std::get<desktop::JsonArray>(nodes->data).front();
        expect(first.is_object() && desktop::json_get_string(std::get<desktop::JsonObject>(first.data), "kdl") == ovpn.custom_kdl,
               "desktop and CLI preserve the same standalone KDL");
        expect(!desktop::read_ovpn_file(dir), "OpenVPN import rejects a directory");
        std::filesystem::resize_file(profile, 0);
        expect(!desktop::read_ovpn_file(profile), "OpenVPN import rejects empty profiles");
        std::filesystem::resize_file(profile, 4 * 1024 * 1024 + 1);
        expect(!desktop::read_ovpn_file(profile), "OpenVPN import rejects oversized profiles");
        expect(!desktop::convert_ovpn("client\ndev tun\nremote vpn.test 1194\nca /outside.pem\n", dir / "secrets"),
               "OpenVPN import rejects external credential files");

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    // M-7: Disabling TUN must NEVER flip an existing disabled proxy inbound to enabled=true.
    auto test_m7_disable_tun_preserves_disabled_proxies() -> void {
        auto dir = make_temp_dir("m7-tun");
        auto cfg = desktop::make_default_desktop_host_config(dir, "/run/nexus.sock");
        cfg.enable_tun = true;
        cfg.enable_mixed = false;
        cfg.mixed_listen = "127.0.0.1:7890";
        cfg.inbounds = {
            desktop::HostInboundConfig{
                .tag = "mixed-in", .type = "mixed", .enabled = false,
                .listen = "127.0.0.1:7890", .allow_lan = false, .username = "keep-u", .password = "keep-p",
            },
            desktop::HostInboundConfig{
                .tag = "socks-disabled", .type = "socks5", .enabled = false,
                .listen = "127.0.0.1:10808", .allow_lan = false,
            },
            desktop::HostInboundConfig{
                .tag = "tun-in", .type = "tun", .enabled = true, .mtu = 1400, .inet4_address = "172.19.0.1/30",
            },
        };

        desktop::reconcile_tun_inbound(cfg, false);
        expect(!cfg.enable_tun && cfg.inbounds.size() == 4,
            "M-7: disabling sole TUN appends a dedicated loopback fallback inbound");
        expect(!cfg.inbounds[0].enabled && cfg.inbounds[0].tag == "mixed-in" &&
               cfg.inbounds[0].username == "keep-u" && cfg.inbounds[0].password == "keep-p",
            "M-7: pre-existing disabled loopback mixed proxy stays enabled=false with credentials intact");
        expect(!cfg.inbounds[1].enabled && cfg.inbounds[1].tag == "socks-disabled",
            "M-7: pre-existing disabled loopback socks5 proxy stays enabled=false");
        expect(!cfg.inbounds[2].enabled && cfg.inbounds[2].type == "tun", "M-7: TUN inbound is disabled");
        expect(cfg.inbounds[3].enabled && cfg.inbounds[3].type == "mixed" &&
               !cfg.inbounds[3].allow_lan && cfg.inbounds[3].tag == "mixed-in-2" &&
               cfg.inbounds[3].listen == "127.0.0.1:7890" && cfg.inbounds[3].username.empty(),
            "M-7: dedicated loopback fallback has unique tag, enabled=true, allow_lan=false, and no stale auth");

        // When another proxy is ALREADY enabled, disabling TUN adds NO fallback and leaves disabled proxies untouched.
        auto with_active = cfg;
        with_active.inbounds.pop_back();
        with_active.inbounds.push_back(desktop::HostInboundConfig{
            .tag = "http-active", .type = "http", .enabled = true, .listen = "127.0.0.1:10809", .allow_lan = false,
        });
        with_active.inbounds[2].enabled = true;
        with_active.enable_tun = true;
        desktop::reconcile_tun_inbound(with_active, false);
        expect(with_active.inbounds.size() == 4 && !with_active.inbounds[0].enabled &&
               !with_active.inbounds[1].enabled && !with_active.inbounds[2].enabled && with_active.inbounds[3].enabled,
            "M-7: disabling TUN when another enabled inbound exists adds no fallback and keeps disabled rows disabled");

        auto flat = desktop::make_default_desktop_host_config(dir, "/run/nexus.sock");
        flat.inbounds.clear();
        flat.enable_tun = true; flat.enable_mixed = false; flat.enable_http = false; flat.enable_socks = false;
        flat.second_local_listen.clear(); flat.lan_listen.clear();
        flat.allow_lan = true; flat.mixed_listen = "0.0.0.0:7890";
        desktop::reconcile_tun_inbound(flat, false);
        expect(!flat.enable_tun && flat.enable_mixed && !flat.allow_lan && flat.mixed_listen == "127.0.0.1:7890",
            "M-7: flat-field TUN disable fallback is strictly loopback");

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    // M-8: Import cancellation token prevents commit and cleans up staged credentials after modal dismissal.
    auto test_m8_import_cancellation_token_and_cleanup() -> void {
        auto dir = make_temp_dir("m8-cancel");
        auto db = desktop::ClientDatabase::open(dir / "nexus-client.db");
        expect(db.has_value(), "open db for M-8");
        auto doc = desktop::make_default_workspace();
        expect(db->save_workspace(doc).has_value(), "seed initial workspace");

        desktop_ui_helpers::ImportCancellationToken token{};
        auto const gen1 = token.begin();
        expect(gen1 == 1 && token.is_current(gen1), "M-8: begin() issues active generation token");

        auto staged_exp = desktop::create_unique_private_subdir(dir / "secrets", "ovpn");
        expect(staged_exp.has_value(), "create staging dir");
        auto staged_path = *staged_exp;
        desktop_ui_helpers::ScopedPrivateDir staged(staged_path);
        expect(desktop::write_private_file_exclusive(staged_path / "ca.secret", "SENSITIVE-CA-PEM"), "stage secret");

        auto const inv = token.invalidate();
        expect(inv > gen1 && !token.is_current(gen1), "M-8: invalidate() cancels in-flight generation token");

        auto complete_import = [&](std::uint64_t tok, desktop_ui_helpers::ScopedPrivateDir& guard) -> bool {
            if (!token.is_current(tok)) { guard.cleanup(); return false; }
            auto next = doc;
            next.outbounds.push_back({.id = "ob-cancelled", .tag = "ob_cancelled", .name = "Cancelled", .kind = "protocol"});
            ++next.revision;
            if (!desktop_ui_helpers::try_commit_workspace_change(&*db, doc, std::move(next))) { guard.cleanup(); return false; }
            guard.commit();
            return true;
        };

        expect(!complete_import(gen1, staged), "M-8: cancelled import refuses to commit workspace");
        std::error_code ec;
        expect(!std::filesystem::exists(staged_path, ec), "M-8: cancelled import deletes staged directory and secrets");
        auto loaded = db->load_workspace();
        expect(loaded.has_value() && loaded->outbounds.empty() && loaded->revision == 0,
            "M-8: SQLite workspace untouched after cancelled import");

        auto const gen2 = token.begin();
        expect(gen2 > inv && token.is_current(gen2) && !token.is_current(gen1),
            "M-8: monotonic token distinguishes new import from stale cancelled import");

        std::filesystem::remove_all(dir, ec);
    }

    // L-2: Delete unused staging directory on structured-only commit; retain only files referenced by custom_kdl.
    auto test_l2_ovpn_staging_dir_cleanup_and_retention() -> void {
        auto dir = make_temp_dir("l2-staging");
        auto secrets_root = dir / "secrets";
        std::error_code ec;

        // 1. Structured-only (kind == "protocol") commit -> delete entire staging dir.
        {
            auto sub = desktop::create_unique_private_subdir(secrets_root, "ovpn");
            expect(sub.has_value(), "create staging dir for structured-only commit");
            auto staged_path = *sub;
            expect(desktop::write_private_file_exclusive(staged_path / "ovpn-ca.secret", "CA-PEM"), "stage ca");
            expect(desktop::write_private_file_exclusive(staged_path / "ovpn-key.secret", "KEY-PEM"), "stage key");
            desktop_ui_helpers::ScopedPrivateDir guard(staged_path);
            std::vector<desktop::OutboundItem> committed{{
                .id = "ob-proto-1", .tag = "ob_proto_1", .name = "Structured OVPN", .kind = "protocol",
                .node = {.protocol = "openvpn-client", .server = "vpn.example.net", .port = 1194},
            }};
            expect(!desktop_ui_helpers::finalize_ovpn_staging_dir(guard, committed) &&
                   guard.committed && guard.path.empty() && !std::filesystem::exists(staged_path, ec),
                "L-2: staging dir deleted after structured-only commit with rollback guard disarmed");
        }

        // 2. Mixed commit -> retain referenced file, prune unreferenced structured duplicate.
        {
            auto sub = desktop::create_unique_private_subdir(secrets_root, "ovpn");
            expect(sub.has_value(), "create staging dir for mixed commit");
            auto staged_path = *sub;
            auto used_file = staged_path / "fallback-ca.secret";
            auto unused_file = staged_path / "structured-ca.secret";
            expect(desktop::write_private_file_exclusive(used_file, "FALLBACK-CA"), "stage fallback ca");
            expect(desktop::write_private_file_exclusive(unused_file, "STRUCTURED-DUP-CA"), "stage dup ca");

            auto used_u8 = used_file.u8string();
            std::string used_utf8(reinterpret_cast<char const*>(used_u8.data()), used_u8.size());
            std::string escaped_kdl_path;
            for (char ch : used_utf8) {
                if (ch == '\\' || ch == '"') escaped_kdl_path.push_back('\\');
                escaped_kdl_path.push_back(ch);
            }
            desktop_ui_helpers::ScopedPrivateDir guard(staged_path);
            std::vector<desktop::OutboundItem> committed{
                {.id = "ob-p", .tag = "ob_p", .name = "Proto", .kind = "protocol"},
                {.id = "ob-k", .tag = "ob_k", .name = "Fallback", .kind = "custom_kdl",
                 .custom_kdl = "endpoint \"ob_k\" type=\"openvpn-client\" { tls { ca-file \"" + escaped_kdl_path + "\" } }\n"},
            };
            expect(desktop_ui_helpers::finalize_ovpn_staging_dir(guard, committed) &&
                   guard.committed && std::filesystem::exists(used_file, ec) && !std::filesystem::exists(unused_file, ec),
                "L-2: referenced staged file retained while unreferenced structured duplicate is wiped and removed");
        }

        // 3. custom_kdl referencing only external paths -> delete staging dir.
        {
            auto sub = desktop::create_unique_private_subdir(secrets_root, "ovpn");
            expect(sub.has_value(), "create staging dir for unreferenced custom_kdl");
            auto staged_path = *sub;
            expect(desktop::write_private_file_exclusive(staged_path / "unused.secret", "UNUSED"), "stage unused");
            desktop_ui_helpers::ScopedPrivateDir guard(staged_path);
            std::vector<desktop::OutboundItem> committed{{
                .id = "ob-ext", .tag = "ob_ext", .name = "Ext", .kind = "custom_kdl",
                .custom_kdl = "endpoint \"ob_ext\" type=\"openvpn-client\" { tls { ca-file \"/etc/ssl/certs/ca-certificates.crt\" } }\n",
            }};
            expect(!desktop_ui_helpers::finalize_ovpn_staging_dir(guard, committed) &&
                   !std::filesystem::exists(staged_path, ec),
                "L-2: staging dir deleted when custom_kdl references no files inside staging dir");
        }

        auto literals = desktop_ui_helpers::extract_kdl_quoted_strings(
            "endpoint \"win\" { tls { ca-file \"C:\\\\Users\\\\Alice\\\\ovpn-1\\\\ca.secret\" } }\n");
        expect(literals.size() == 2 && literals[1] == R"(C:\Users\Alice\ovpn-1\ca.secret)",
            "L-2: extract_kdl_quoted_strings unescapes Windows KDL backslash paths accurately");

        std::filesystem::remove_all(dir, ec);
    }

    auto test_audit_security_and_parity_regressions() -> void {
        auto dir = make_temp_dir("audit-regressions");
        auto tok_file = dir / "ctl.tok";
        { std::ofstream(tok_file) << "desktop-test-token-123\r\n"; }
        auto const bearer = " bearer-token-file=\"" + tok_file.generic_string() + "\"\n";
        auto c1 = desktop_ui_helpers::parse_control_config(
            "// control http-listen=\"127.0.0.1:9999\"\n/* control http-listen=\"127.0.0.1:8888\" */\n"
            "control http-listen=\"127.0.0.1:19191\"" + bearer);
        expect(c1.http_host == "127.0.0.1" && c1.http_port == 19191 && c1.bearer_token == "desktop-test-token-123",
            "control projection shares the KDL parser and preserves the bearer");
        auto c2 = desktop_ui_helpers::parse_control_config(
            "control \\\n  http-listen=\"[::]:19292\" \\\n" + bearer);
        expect(c2.http_host == "::1" && c2.http_port == 19292 && c2.bearer_token == "desktop-test-token-123",
            "control projection handles line continuations and wildcard IPv6");
        expect(!desktop_ui_helpers::parse_control_config("control http-listen=\"10.1.2.3:19292\"" + bearer).http_port,
            "a service configuration never sends its token to a remote host");
        expect(!desktop_ui_helpers::parse_control_config("control http-listen=\"127.0.0.1:18080\"\ncontrol http-listen=\"[::1]:18081\"\n").http_port,
            "reject duplicate control nodes instead of silently adopting the last one");
        expect(!desktop_ui_helpers::parse_control_config("/- control http-listen=\"127.0.0.1:18080\"\n").http_port,
            "ignored control nodes do not fall back to another listener");

        auto host = desktop::make_default_desktop_host_config(dir, "/run/nexus.sock");
        host.max_emitted_outbounds = 0;
        host.max_selector_members = 20000;
        (void)desktop::normalize_desktop_host_config(host, true);
        expect(host.max_emitted_outbounds == 0 && host.max_selector_members == 20000,
            "normalize_desktop_host_config preserves 0 unbounded max_emitted_outbounds and large caps");
        auto host_rt = desktop::desktop_host_from_json(desktop::desktop_host_to_json(host));
        expect(host_rt.has_value() && host_rt->max_emitted_outbounds == 0 && host_rt->max_selector_members == 20000,
            "host JSON round-trip preserves max_emitted_outbounds == 0 and large max_selector_members");
        host.max_emitted_outbounds = 50000;
        (void)desktop::normalize_desktop_host_config(host, true);
        expect(host.max_emitted_outbounds == 50000, "large max_emitted_outbounds not clamped at 16384");

        auto db = desktop::ClientDatabase::open(dir / "sec.db");
        expect(db.has_value(), "open db for password guard test");
        expect(!db->set_host_kv("desktop_host", R"({"inbounds":[{"tag":"lan","password":"leak"}]})").has_value(),
            "host_kv rejects non-empty inbounds[].password secret");
        expect(db->set_host_kv("desktop_host", R"({"inbounds":[{"tag":"lan","password":""}]})").has_value(),
            "host_kv permits cleared empty password field");

        auto doc = desktop::make_default_workspace();
        expect(!desktop_ui_helpers::upsert_subscription_v2(doc, "", "B1", "node_list", "", "tg://resolve?domain=x", "", "", "", "").has_value() &&
               !desktop_ui_helpers::upsert_subscription_v2(doc, "", "B2", "node_list", "", "mailto:a@b.com", "", "", "", "").has_value() &&
               desktop_ui_helpers::upsert_subscription_v2(doc, "", "Ok", "node_list", "", "https://sub.example.net/list", "", "", "", "").has_value(),
            "upsert_subscription_v2 restricts fetch URL to http(s)://");

        auto ssh_ob = desktop_ui_helpers::build_outbound_from_share_uri(
            "ssh://u:p@h.example.net:22?host-key-sha256=SHA256:abc123#SSHNode", "manual", 0);
        expect(ssh_ob.has_value() && !ssh_ob->node.tls.enabled && ssh_ob->node.tls.sni.empty() &&
               ssh_ob->node.tls.cert_sha256.empty() && ssh_ob->node.extra.ssh_host_key_sha256 == std::vector<std::string>{"SHA256:abc123"},
            "SSH share link disables TLS and routes host-key-sha256 to extra.ssh_host_key_sha256");
        auto tuic_ob = desktop_ui_helpers::build_outbound_from_share_uri(
            "tuic://11111111-2222-3333-4444-555555555555:pw@t.example.net:443?cc=bbr&udp_relay_mode=quic#TUICNode", "manual", 1);
        expect(tuic_ob.has_value() && tuic_ob->node.tls.enabled && tuic_ob->node.extra.tuic_congestion_control == "bbr" &&
               tuic_ob->node.extra.tuic_udp_over_stream,
            "TUIC share link preserves congestion_control and udp_relay_mode=quic");
        auto hy2_ob = desktop_ui_helpers::build_outbound_from_share_uri(
            "hy2://pw@hy.example.net:443?cc=bbr#Hy2Node", "manual", 2);
        expect(hy2_ob.has_value() && hy2_ob->node.tls.enabled && hy2_ob->node.extra.tuic_congestion_control.empty(),
            "Hy2 share link does not write cc into tuic_congestion_control");

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
}

auto main() -> int {
    try {
        test_h6_m11_structured_codec_sqlite_and_edit_parity();
        test_m7_disable_tun_preserves_disabled_proxies();
        test_m8_import_cancellation_token_and_cleanup();
        test_l2_ovpn_staging_dir_cleanup_and_retention();
        test_audit_security_and_parity_regressions();
        std::println("nexus-desktop-r2-c2-fixes-tests: ALL PASSED");
        return 0;
    } catch (std::exception const& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
