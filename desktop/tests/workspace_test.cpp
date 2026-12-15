#ifndef _WIN32
#include <sys/stat.h>
#endif

import std;
import desktop.desktop_host_config;
import desktop.mini_json;
import desktop.share_link;
import desktop.telemetry_store;
import desktop.workspace_composer;
import desktop.workspace_models;
import desktop.workspace_store;

#include "../src/workspace_ui_helpers.hpp"

namespace {
    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) throw std::runtime_error(std::string(msg));
    }

    auto make_temp_dir(std::string_view suffix) -> std::filesystem::path {
        auto dir = std::filesystem::temp_directory_path() / ("nexus-ws-test-" + std::string(suffix));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
        return dir;
    }

    auto test_workspace_v2_roundtrip_and_0600() -> void {
        auto dir = make_temp_dir("roundtrip");
        auto ws_path = dir / "workspace.json";

        auto doc = desktop::make_default_workspace();
        doc.revision = 7;
        doc.updated_at_ms = 1764000000000LL;

        desktop::OutboundItem p_node{
            .id = "n-hk-1", .tag = desktop::make_outbound_tag("n-hk-1"),
            .name = "HK Edge 01", .subscription_id = "sub-main", .kind = "protocol",
        };
        p_node.node.protocol = "vless";
        p_node.node.server = "hk1.example.net";
        p_node.node.port = 443;
        p_node.node.password = "secret-uuid-token";
        p_node.node.flow = "xtls-rprx-vision";
        p_node.node.tls.enabled = true;
        p_node.node.tls.sni = "cdn.example.net";
        p_node.node.tls.cert_sha256 = {"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"};
        p_node.node.tls.reality_public_key = "pub-key-123";
        p_node.node.transport.type = "tcp"; // must normalize to "" on decode!
        p_node.node.transport.path = "/stream";
        p_node.node.multiplex = {.enabled = true, .protocol = "h2mux", .max_connections = 4, .padding = true};
        p_node.node.extra.hy2_ports = "20000-20100";
        p_node.node.extra.tuic_udp_over_stream = true;
        doc.outbounds.push_back(std::move(p_node));

        doc.outbounds.push_back({
            .id = "co-1", .tag = desktop::make_outbound_tag("co-1"),
            .name = "Custom Out", .subscription_id = "manual", .kind = "custom_kdl",
            .custom_kdl = "outbound \"{{tag}}\" type=\"direct\" {}\n",
            .detour_target = "n-hk-1",
        });

        doc.groups.push_back({
            .id = "grp-auto", .tag = desktop::make_group_tag("grp-auto"),
            .name = "Auto Fastest", .mode = "url-test",
            .static_members = {"n-hk-1"},
            .probe = {.tolerance_ms = 80},
        });

        doc.raw_configs.push_back({
            .id = "raw-1", .name = "Full Lab", .override_dns = true,
            .kdl = "schema-version 2\noutbound \"direct\" type=\"direct\" {}\n",
        });

        doc.subscriptions.push_back({
            .id = "sub-main", .name = "Main Sub", .kind = "full_config", .full_config_mode = "imported_graph",
            .default_detour_target = "co-1",
            .url = "https://sub.example.net/feed",
            .more_urls = {"https://backup.example.net/feed", "javascript:alert(1)"},
            .enabled = true, .auto_update_minutes = 60,
            .usage = {.upload_bytes = 1024, .download_bytes = 4096, .total_bytes = 1048576, .expire_unix_sec = 1893456000,
                      .web_page_url = "https://portal.example.net", .support_url = "ftp://evil.example.net/support"},
        });

        doc.routing_schemes[0].rules.push_back({
            .id = "r-dev", .enabled = true, .scope = "both", .target = "grp-auto",
            .domains = {"dev.example.org"}, .desktop_process = {"curl", "git"}, .android_packages = {"org.example.app"},
            .tls_fragment = true,
        });

        doc.dns.mode = "simple";
        doc.dns.simple.fake_ip_enabled = true;
        doc.dns.simple.remote_detour_target = "grp-auto";
        doc.dns.simple.strategy = "prefer_ipv4";

        expect(desktop::save_workspace_atomic(ws_path, doc), "save_workspace_atomic succeeds");
#ifndef _WIN32
        struct stat st{};
        expect(::stat(ws_path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "workspace.json written with 0600 mode");
#endif
        auto loaded = desktop::load_workspace(ws_path);
        expect(loaded.has_value(), "load_workspace succeeds");
        expect(loaded->schema_version == 2 && loaded->revision == 7, "schema_version=2 and revision preserved");
        expect(loaded->outbounds.size() == 2 && loaded->groups.size() == 2 && loaded->raw_configs.size() == 1,
            "outbounds, groups, raw_configs round-tripped");
        expect(loaded->outbounds[0].node.transport.type.empty(), "transport.type='tcp' normalized to empty on decode");
        expect(loaded->outbounds[0].node.tls.cert_sha256.size() == 1 && loaded->outbounds[0].node.extra.tuic_udp_over_stream,
            "nested node TLS + extra fields round-tripped");
        expect(loaded->outbounds[1].detour_target == "n-hk-1", "leaf detour_target preserved");
        expect(loaded->groups[1].mode == "url-test" && loaded->groups[1].probe.tolerance_ms == 80,
            "group probe round-tripped");
        expect(loaded->subscriptions.size() == 1 && loaded->subscriptions[0].default_detour_target == "co-1" &&
               loaded->subscriptions[0].kind == "full_config",
            "v2 subscription kind & default_detour_target preserved");
        expect(loaded->subscriptions[0].more_urls.size() == 1 && loaded->subscriptions[0].usage.support_url.empty(),
            "unsafe subscription URLs stripped on workspace_from_json");
        expect(loaded->routing_schemes[0].rules.back().desktop_process.size() == 2 &&
               loaded->routing_schemes[0].rules.back().target == "grp-auto",
            "desktop_process & v2 TargetRef preserved");
        expect(loaded->dns.simple.fake_ip_v4_pool == "198.18.0.0/16" &&
               loaded->dns.simple.remote_detour_target == "grp-auto",
            "SimpleDNS invariants & remote_detour_target preserved");

        auto raw_ws = desktop::workspace_to_json(*loaded);
        expect(!raw_ws.contains("mixed_listen") && !raw_ws.contains("tun_strict_route") && !raw_ws.contains("delay_ms"),
            "workspace.json excludes host and telemetry fields");
        expect(!raw_ws.contains("parallel_query") && !raw_ws.contains("direct_expected_rule_sets") && !raw_ws.contains("fake_ip_global"),
            "3 dead SimpleDNS toggles completely removed from Workspace v2 JSON");

        // Unsupported v1 JSON and absent/non-integer schema_version rejected strictly (P3A-M5)
        std::string v1_json = R"({"schema_version":1,"revision":19,"profiles":[{"id":"p1","remarks":"HK Node","subscription_id":"manual","kind":"node","node":{"protocol":"vless","server":"hk.example.net","port":443,"password":"u1"}}]})";
        expect(!desktop::workspace_from_json(v1_json).has_value(),
            "workspace_from_json rejects schema_version=1 cleanly");
        for (char const* bad_ws : {
                 R"({"revision":1,"outbounds":[]})",
                 R"({"schema_version":null,"outbounds":[]})",
                 R"({"schema_version":"2","outbounds":[]})",
                 R"({"schema_version":2.0,"outbounds":[]})",
                 R"({"schema_version":2e0,"outbounds":[]})",
                 R"({"schema_version":3,"outbounds":[]})",
             }) {
            expect(!desktop::workspace_from_json(bad_ws).has_value(),
                "workspace_from_json strictly requires explicit integer schema_version == 2");
        }
        expect(desktop::workspace_from_json(R"({"schema_version":2})").has_value(),
            "workspace_from_json accepts explicit integer schema_version == 2");
        expect(!desktop::desktop_host_from_json(R"({"schema_version":1,"platform":"desktop-linux"})").has_value(),
            "desktop_host_from_json rejects schema_version=1 cleanly");
        expect(!desktop::desktop_host_from_json(R"({"platform":"desktop-linux"})").has_value(),
            "desktop_host_from_json rejects absent schema_version cleanly");

        auto parsed_big = desktop::json_parse(R"({"big": 1e300, "ok": 42.0})");
        expect(parsed_big.has_value() && parsed_big->is_object(), "json_parse big double");
        auto const& bobj = std::get<desktop::JsonObject>(parsed_big->data);
        expect(desktop::json_get_i64(bobj, "big", -9) == -9 && desktop::json_get_i64(bobj, "ok", -9) == 42,
            "json_get_i64 range-checks double before int64 cast");

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    auto test_subscription_link_validation() -> void {
        expect(desktop::is_safe_subscription_link("HTTPS://portal.example.net/dashboard") &&
               desktop::is_safe_subscription_link("TG://resolve?domain=nexus") &&
               !desktop::is_safe_subscription_link("javascript:alert(1)") &&
               !desktop::is_safe_subscription_link("ftp://evil.example.net/feed") &&
               !desktop::is_safe_subscription_link("data:text/html,<script>"),
            "zero-alloc is_safe_subscription_link accurate");
    }

    auto test_host_canonical_inbounds_bearer_and_telemetry() -> void {
        auto dir = make_temp_dir("host");
        auto cfg = desktop::make_default_desktop_host_config(dir, "/run/nexus.sock", dir / "cache", dir / "logs" / "nexus-core.log");
        expect(cfg.schema_version == 2 && !cfg.control_bearer_file.empty(), "default v2 host has control_bearer_file");
        std::filesystem::path token_p(cfg.control_bearer_file);
        expect(std::filesystem::is_regular_file(token_p), "control-http.token provisioned on disk");
#ifndef _WIN32
        struct stat st{};
        expect(::stat(token_p.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "control-http.token is 0600");
#endif
        std::string first_tok;
        { std::ifstream in(token_p); std::getline(in, first_tok); }
        expect(first_tok.size() == 64, "control-http.token is 32-byte (64-hex) random token");
        expect(desktop::ensure_control_bearer_token(token_p), "ensure_control_bearer_token idempotent");
        std::string second_tok;
        { std::ifstream in(token_p); std::getline(in, second_tok); }
        expect(first_tok == second_tok, "existing bearer token never overwritten");

        // Linux strict_route notice + no-inbound warning
        cfg.platform = "desktop-linux";
        cfg.enable_mixed = true;
        cfg.allow_lan = true;
        cfg.enable_tun = true;
        cfg.tun_strict_route = true;
        auto lan_notices = desktop::normalize_desktop_host_config(cfg, true);
        expect(!cfg.allow_lan && lan_notices.size() == 1, "Linux strict_route disables allow_lan with notice");

        desktop::DesktopHostConfig none_cfg = cfg;
        none_cfg.enable_mixed = false; none_cfg.enable_http = false; none_cfg.enable_socks = false;
        none_cfg.enable_tun = false; none_cfg.lan_listen.clear(); none_cfg.second_local_listen.clear();
        expect(desktop::normalize_desktop_host_config(none_cfg, true).size() == 1, "warns when all inbounds disabled");

        // Canonical HostConfig.inbounds[] replaces deleted apply_desktop_inbounds_overlay hack!
        desktop::DesktopHostConfig combo_cfg = none_cfg;
        combo_cfg.enable_mixed = true;
        combo_cfg.mixed_listen = "127.0.0.1:7890";
        combo_cfg.enable_http = true;
        combo_cfg.http_listen = "127.0.0.1:10809";
        combo_cfg.enable_socks = true;
        combo_cfg.socks_listen = "127.0.0.1:10808";
        combo_cfg.allow_lan = true;
        combo_cfg.lan_username = "alice";
        combo_cfg.lan_password = "secret-pw";
        combo_cfg.enable_tun = true;
        combo_cfg.tun_strict_route = false;
        expect(desktop::normalize_desktop_host_config(combo_cfg, true).empty(), "Mixed+HTTP+SOCKS5+TUN valid");

        auto core_json = desktop::desktop_host_to_core_json(combo_cfg);
        auto parsed_host = desktop::json_parse(core_json);
        expect(parsed_host.has_value() && parsed_host->is_object(), "desktop_host_to_core_json produces valid JSON");
        auto const& hobj = std::get<desktop::JsonObject>(parsed_host->data);
        auto const* inbs = desktop::json_find(hobj, "inbounds");
        expect(inbs && inbs->is_array() && std::get<desktop::JsonArray>(inbs->data).size() == 4,
            "canonical HostConfig.inbounds[] emits Mixed + HTTP + SOCKS5 + TUN entries cleanly");
        expect(core_json.contains("\"schema_version\": 2") &&
               core_json.contains("\"allow_lan\": true") &&
               core_json.contains("\"127.0.0.1:7890\"") &&
               core_json.contains("\"127.0.0.1:10809\"") &&
               core_json.contains("\"127.0.0.1:10808\"") &&
               core_json.contains("\"username\": \"alice\"") &&
               core_json.contains("\"type\": \"tun\"") &&
               core_json.contains("\"cache_dir\"") &&
               core_json.contains("\"log_file\""),
            "canonical HostConfig v2 JSON carries Allow LAN, auth, TUN, cache_dir, and log_file");

        // P3A-M1 + R2-LOW: Loopback listeners (including [0::1] / [0:0::0001]) MUST NOT carry LAN creds when allow_lan=false.
        desktop::DesktopHostConfig loop_cfg = combo_cfg;
        loop_cfg.allow_lan = false;
        loop_cfg.enable_socks = false;
        loop_cfg.mixed_listen = "[0::1]:7890";
        loop_cfg.http_listen = "[0:0::0001]:10809";
        loop_cfg.second_local_listen = "[::1]:10810";
        loop_cfg.lan_listen.clear();
        auto loop_inbs = desktop::build_canonical_inbounds(loop_cfg);
        expect(loop_inbs.size() == 4, "loopback config emits mixed-in, http-in, local-in-2, tun-in");
        for (auto const& in : loop_inbs) {
            expect(in.username.empty() && in.password.empty(),
                "loopback inbound must not receive LAN credentials when allow_lan=false");
        }
        auto loop_core_json = desktop::desktop_host_to_core_json(loop_cfg);
        expect(!loop_core_json.contains("\"username\": \"alice\"") && !loop_core_json.contains("\"password\": \"secret-pw\""),
            "desktop_host_to_core_json omits LAN creds on loopback inbounds when allow_lan=false");

        // Client LOW: valid mixed IPv6 loopback stays unauthenticated; malformed port tails must NOT classify as loopback.
        desktop::DesktopHostConfig mixed_loop_cfg = loop_cfg;
        mixed_loop_cfg.mixed_listen = "[::0.0.0.1]:7890";
        mixed_loop_cfg.http_listen = "[0::0.0.0.1]:10809";
        mixed_loop_cfg.second_local_listen.clear();
        mixed_loop_cfg.enable_tun = false;
        for (auto const& in : desktop::build_canonical_inbounds(mixed_loop_cfg)) {
            expect(in.username.empty() && in.password.empty(),
                "valid mixed IPv6 loopback endpoint must stay unauthenticated");
        }
        for (std::string_view bad_ep : {
                 "[::0.0.0.1]:bad", "[::1]:bad", "[::1]:0", "[::1]:65536", "[::1]:080",
                 "[::1]", "[::1]trailing", "[127.0.0.1]:7890", "127.0.0.1:bad", "127.0.0.1:0", "localhost:bad"}) {
            desktop::DesktopHostConfig bad_cfg = mixed_loop_cfg;
            bad_cfg.enable_http = false;
            bad_cfg.mixed_listen = std::string(bad_ep);
            auto bad_inbs = desktop::build_canonical_inbounds(bad_cfg);
            expect(bad_inbs.size() == 1 && bad_inbs[0].username == "alice" && bad_inbs[0].password == "secret-pw",
                "malformed loopback endpoint must not be classified as loopback");
        }

        // Half-credentials on LAN-exposed inbound preserve username so Core rejects fail-closed!
        desktop::DesktopHostConfig half_lan = combo_cfg;
        half_lan.allow_lan = true;
        half_lan.lan_username = "alice";
        half_lan.lan_password.clear();
        auto half_json = desktop::desktop_host_to_core_json(half_lan);
        expect(half_json.contains("\"username\": \"alice\"") && !half_json.contains("\"password\""),
            "LAN-exposed inbound preserves username without password so Core rejects incomplete credentials fail-closed");

        // Non-loopback or lan-in listener STILL receives LAN creds even when allow_lan=false.
        loop_cfg.lan_listen = "0.0.0.0:7891";
        auto with_lan_in = desktop::build_canonical_inbounds(loop_cfg);
        bool saw_lan_auth = false, saw_loop_clean = false;
        for (auto const& in : with_lan_in) {
            if (in.tag == "lan-in") saw_lan_auth = (in.username == "alice" && in.password == "secret-pw");
            if (in.tag == "mixed-in") saw_loop_clean = (in.username.empty() && in.password.empty());
        }
        expect(saw_lan_auth && saw_loop_clean, "lan-in receives LAN creds while loopback mixed-in stays unauthenticated");

        // P3A-M8: Rule explainer inbound tag derives from canonical inbounds ("local-in-2" for second_local_listen).
        desktop::DesktopHostConfig second_only = none_cfg;
        second_only.second_local_listen = "127.0.0.1:10808";
        expect(desktop::select_canonical_inbound_tag(second_only) == "local-in-2" &&
               desktop::select_canonical_inbound_tag(second_only, "socks-in") == "local-in-2",
            "select_canonical_inbound_tag selects local-in-2 instead of stale socks-in");

        // P3A-M4: Explicit Core-valid inbounds[] round-trip faithfully through decode -> encode -> core JSON.
        std::string explicit_host_json = R"({
            "schema_version": 2,
            "platform": "desktop-linux",
            "inbounds": [
                {"tag": "corp-mixed", "type": "mixed", "listen": "127.0.0.1:8888"},
                {"tag": "lan-socks", "type": "socks5", "listen": "0.0.0.0:1080", "username": "bob", "password": "pw"},
                {"tag": "tun-custom", "type": "tun", "interface_name": "utun9", "device_mode": "bridge", "mtu": 1420, "inet4_address": "172.19.0.1/30", "udp_mapping": "address-port-dependent", "udp_filtering": "address-dependent"}
            ]
        })";
        auto exp_host = desktop::desktop_host_from_json(explicit_host_json);
        expect(exp_host.has_value() && exp_host->inbounds.size() == 3 &&
               exp_host->inbounds[0].tag == "corp-mixed" && exp_host->inbounds[0].enabled &&
               exp_host->inbounds[1].username == "bob" && exp_host->inbounds[1].password == "pw" &&
               exp_host->inbounds[2].device_mode == "bridge" && exp_host->inbounds[2].mtu == 1420 &&
               exp_host->inbounds[2].udp_mapping == "address-port-dependent" &&
               exp_host->inbounds[2].udp_filtering == "address-dependent",
            "desktop_host_from_json decodes explicit Core-valid inbounds[] with udp_mapping/udp_filtering");
        expect(desktop::select_canonical_inbound_tag(*exp_host) == "corp-mixed",
            "select_canonical_inbound_tag respects explicit inbound tags");
        auto exp_rt = desktop::desktop_host_from_json(desktop::desktop_host_to_json(*exp_host));
        expect(exp_rt.has_value() && exp_rt->inbounds.size() == 3 && exp_rt->inbounds[0].tag == "corp-mixed" &&
               exp_rt->inbounds[2].device_mode == "bridge" && exp_rt->inbounds[2].udp_mapping == "address-port-dependent" &&
               exp_rt->inbounds[2].udp_filtering == "address-dependent",
            "desktop_host_to_json preserves explicit inbounds[] across round-trip");
        auto exp_core = desktop::desktop_host_to_core_json(*exp_host);
        expect(exp_core.contains("\"corp-mixed\"") && exp_core.contains("\"lan-socks\"") &&
               exp_core.contains("\"bridge\"") && exp_core.contains("\"udp_mapping\"") &&
               !exp_core.contains("endpoint_independent_nat"),
            "desktop_host_to_core_json preserves modern TUN schema with zero legacy NAT fields");
        expect(!desktop::desktop_host_from_json(
                   R"({"schema_version":2,"platform":"desktop-linux","inbounds":[{"tag":"t","type":"tun","udp_mapping":"bad-mode"}]})").has_value(),
            "desktop_host_from_json rejects invalid udp_mapping value");
        expect(!desktop::desktop_host_from_json(
                   R"({"schema_version":2,"platform":"desktop-linux","inbounds":[{"tag":"t","type":"tun","mtu":-1}]})").has_value(),
            "desktop_host_from_json rejects negative inbound mtu");

        // Workers validation & round-trip
        expect(desktop::is_valid_workers_spec("") && desktop::is_valid_workers_spec("auto") &&
               desktop::is_valid_workers_spec("max-2") && !desktop::is_valid_workers_spec("max-bad"),
            "is_valid_workers_spec matches Core grammar");
        auto w_cfg = desktop::make_default_desktop_host_config(dir, "/run/nexus.sock");
        w_cfg.workers = 24; w_cfg.workers_spec = "max-2"; w_cfg.workers_max = 12;
        expect(desktop::normalize_desktop_host_config(w_cfg, true).empty(), "valid workers preserved");
        auto w_parsed = desktop::desktop_host_from_json(desktop::desktop_host_to_json(w_cfg));
        expect(w_parsed.has_value() && w_parsed->workers == 24 && w_parsed->workers_spec == "max-2" && w_parsed->workers_max == 12,
            "workers > 16, workers_spec, and workers_max round-trip cleanly");

        desktop::TelemetryStoreData tel{.schema_version = 1, .active_profile_id = "p1"};
        tel.entries.push_back({.profile_id = "p1", .delay_ms = 42});
        tel.entries.push_back({.profile_id = "p-stale", .delay_ms = 99});
        expect(desktop::prune_telemetry_entries(tel, {"p1"}) == 1 && tel.entries.size() == 1, "stale telemetry pruned");

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    auto test_live_switch_tun_and_nontun_and_v2_builders() -> void {
        auto doc = desktop::make_default_workspace();
        desktop::OutboundItem hk{.id = "hk-edge-01", .tag = desktop::make_outbound_tag("hk-edge-01"), .name = "HK Edge 01", .kind = "protocol"};
        desktop::OutboundItem sg{.id = "sg-edge-02", .tag = desktop::make_outbound_tag("sg-edge-02"), .name = "SG Edge 02", .kind = "protocol"};
        doc.outbounds = {hk, sg};

        expect(desktop::resolve_live_switch_tag(doc, "hk-edge-01") == hk.tag, "resolve_live_switch_tag resolves collision-free outbound tag");
        expect(desktop::resolve_live_switch_tag(doc, "grp_proxy") == "proxy", "resolve_live_switch_tag resolves canonical grp_proxy tag");
        expect(desktop::resolve_display_name(doc, hk.tag, true) == "HK Edge 01", "resolve_display_name hides raw ob_ tag");

        auto sample = std::format(
            R"({{"ok":true,"active_tag":"{}","selector_tag":"proxy","selector_members":["{}","{}"],"warnings":[],"errors":[],"secret_files":[],"kdl":"schema-version 2\n"}})",
            hk.tag, hk.tag, sg.tag);
        auto res = desktop::parse_workspace_compose_json(sample);

        // CRITICAL Wave 2 Requirement: 1ms PUT /v1/groups/{tag} hot-switch MUST be enabled whenever Core is running!
        auto live_hk = desktop::decide_live_group_switch(true, res.selector_tag, res.selector_members, hk.tag);
        auto live_sg = desktop::decide_live_group_switch(true, res.selector_tag, res.selector_members, sg.tag);
        auto live_stopped = desktop::decide_live_group_switch(false, res.selector_tag, res.selector_members, hk.tag);
        expect(live_hk.can_live_switch && live_hk.target_tag == hk.tag, "1ms live switch enabled for HK member");
        expect(live_sg.can_live_switch && live_sg.target_tag == sg.tag, "1ms live switch enabled for SG member");
        expect(!live_stopped.can_live_switch, "live switch disabled when Core is stopped");

        // Verify compose & refresh argvs
        auto argv_cmp = desktop::build_workspace_compose_argv("/usr/bin/nexus", "/cfg/ws.json", "/cfg/host.json", "/cfg/sec", hk.id);
        expect(argv_cmp.size() == 12 && argv_cmp.back() == "--json-result", "compose argv omits --emit-kdl when empty");
        auto argv_ref = desktop::build_workspace_refresh_argv("/usr/bin/nexus", "/cfg/ws.json", "sub-1", "/tmp/feed.txt", "auto", 1000, "/tmp/out.json");
        expect(argv_ref.size() == 16 && argv_ref[2] == "refresh-subscription" && argv_ref.back() == "--json-result",
            "refresh-subscription argv well-formed");

        // Share URI parser + VLESS+Reality ?type=tcp normalization
        std::unordered_set<std::string> ids;
        auto vless_ok = desktop_ui_helpers::build_outbound_from_share_uri(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=cdn.example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA#HK%20Vision",
            "manual", ids, 0);
        expect(vless_ok.has_value() && vless_ok->kind == "protocol" && vless_ok->node.transport.type.empty() &&
               vless_ok->node.flow == "xtls-rprx-vision" && vless_ok->node.tls.enabled &&
               vless_ok->node.tls.reality_public_key == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" &&
               vless_ok->tag.starts_with("ob_"),
            "VLESS+Reality+Vision with ?type=tcp builds valid v2 protocol OutboundItem");

        expect(desktop_ui_helpers::is_ip_or_cidr_rule_token("1.1.1.1") &&
               desktop_ui_helpers::is_ip_or_cidr_rule_token("2001:db8::1") &&
               desktop_ui_helpers::is_ip_or_cidr_rule_token("private") &&
               !desktop_ui_helpers::is_ip_or_cidr_rule_token("example.com"),
            "routing token classifier accurate");

        for (char const* ok : {"2001:2::/48", "fc00::/18", "fd00::/64", "100::/64"})
            expect(desktop_ui_helpers::is_valid_fakeip_ipv6_cidr(ok), "valid FakeIP IPv6 CIDR accepted");
        for (char const* bad : {"100::/48", "fc00::1/18", "2001:db8::/32", "::1/128"})
            expect(!desktop_ui_helpers::is_valid_fakeip_ipv6_cidr(bad), "invalid FakeIP IPv6 CIDR rejected");

        // Cold-start workspace invariants + v2 structured form builders
        auto empty_doc = desktop::make_default_workspace();
        desktop::TelemetryStoreData empty_tel{};
        (void)desktop_ui_helpers::ensure_workspace_ready(empty_doc, empty_tel);
        expect(desktop::canonical_proxy_group(empty_doc) != nullptr && !empty_doc.routing_schemes.empty(),
            "ensure_workspace_ready guarantees canonical grp_proxy and default routing scheme");

        desktop_ui_helpers::OutboundFormDraft node_draft{};
        node_draft.proto = "vless"; node_draft.tag = "Tokyo-01"; node_draft.host = "jp.example.net";
        node_draft.port = "443"; node_draft.secret = "11111111-2222-3333-4444-555555555555";
        node_draft.flow = "xtls-rprx-vision"; node_draft.sni = "cdn.example.net";
        node_draft.use_reality = true; node_draft.reality_pbk = "pub123"; node_draft.transport = "tcp";
        node_draft.detour_target = "hk-edge-01";
        auto built_node = desktop_ui_helpers::build_outbound_from_form(node_draft, ids, 0);
        expect(built_node.has_value() && built_node->kind == "protocol" && built_node->node.protocol == "vless" &&
               built_node->detour_target == "hk-edge-01" && built_node->node.transport.type.empty() &&
               built_node->node.tls.reality_public_key == "pub123",
            "build_outbound_from_form builds v2 protocol OutboundItem with leaf detour_target");

        desktop_ui_helpers::RouteRuleFormDraft rr_draft{};
        rr_draft.conditions = {{"domain", "api.example.com"}, {"port", "443"}, {"process-name", "curl"}};
        rr_draft.action_kind = "route"; rr_draft.target_outbound = "direct"; rr_draft.tls_fragment = true;
        auto built_rr = desktop_ui_helpers::build_routing_rule_from_draft(rr_draft, doc, 0);
        expect(built_rr.has_value() && built_rr->target == "direct" && built_rr->tls_fragment &&
               built_rr->domains.size() == 1 && built_rr->domains[0] == "full:api.example.com" &&
               built_rr->ports.size() == 1 && built_rr->desktop_process.size() == 1,
            "build_routing_rule_from_draft builds v2 RoutingRule");

        desktop_ui_helpers::DnsRuleFormDraft dr_draft{
            .match_kind = "domain-suffix", .match_value = "internal.corp", .action_kind = "direct", .target_server = "direct",
        };
        auto built_dr = desktop_ui_helpers::build_dns_rule_from_draft(dr_draft, 1);
        expect(built_dr.has_value() && built_dr->scope == "dns_only" && built_dr->target == "direct",
            "build_dns_rule_from_draft builds v2 dns_only rule");

        desktop_ui_helpers::OutboundFormDraft wg_draft{};
        wg_draft.proto = "wireguard"; wg_draft.tag = "SG-WG"; wg_draft.host = "wg.example.net"; wg_draft.port = "51820";
        wg_draft.secret = "cHJpdmF0ZS1rZXk="; wg_draft.wg_peer_pbk = "cGVlci1wdWJrZXk=";
        wg_draft.wg_local_cidr = "10.0.0.2/32, fd00::2/128"; wg_draft.wg_mtu = "1420";
        auto built_wg = desktop_ui_helpers::build_outbound_from_form(wg_draft, ids, 2);
        expect(built_wg.has_value() && built_wg->node.protocol == "wireguard" &&
               built_wg->node.extra.wg_local_addresses.size() == 2 && built_wg->node.extra.wg_mtu == 1420,
            "WireGuard form builder works cleanly");

        desktop_ui_helpers::OutboundFormDraft sn6{};
        sn6.proto = "snell"; sn6.tag = "JP-Snell6"; sn6.host = "sn6.example.net"; sn6.port = "6160";
        sn6.secret = "psk6"; sn6.snell_ver = 6; sn6.snell_mode = "unshaped"; sn6.snell_userkey = "ukey";
        auto b_sn6 = desktop_ui_helpers::build_outbound_from_form(sn6, ids, 3);
        expect(b_sn6 && b_sn6->node.extra.snell_version == 6 && b_sn6->node.extra.snell_mode == "unshaped" && b_sn6->node.extra.snell_userkey == "ukey", "Snell v6 builder");
        desktop_ui_helpers::OutboundFormDraft ts{};
        ts.proto = "tailscale"; ts.tag = "Corp-TS"; ts.ts_auth_key = "tskey-auth-123"; ts.ts_hostname = "dev-box"; ts.ts_accept_routes = true; ts.endpoint_system = true; ts.endpoint_interface_name = "ts0";
        auto b_ts = desktop_ui_helpers::build_outbound_from_form(ts, ids, 4);
        expect(b_ts && b_ts->node.protocol == "tailscale" && b_ts->node.extra.ts_accept_routes && b_ts->node.extra.endpoint_interface_name == "ts0", "Tailscale builder");
        desktop_ui_helpers::OutboundFormDraft ovpn{};
        ovpn.proto = "openvpn-client"; ovpn.tag = "EU-OVPN"; ovpn.host = "vpn.example.net"; ovpn.port = "1194"; ovpn.ovpn_transport = "tcp"; ovpn.ovpn_cipher = "AES-256-GCM"; ovpn.ovpn_tls_auth_mode = "tls-crypt";
        auto b_ovpn = desktop_ui_helpers::build_outbound_from_form(ovpn, ids, 5);
        expect(b_ovpn && b_ovpn->node.protocol == "openvpn-client" && b_ovpn->node.extra.ovpn_transport == "tcp" && b_ovpn->node.extra.ovpn_tls_auth_mode == "tls-crypt", "OpenVPN builder");
        auto ovpn_argv = desktop::build_convert_ovpn_argv("/usr/bin/nexus", "/tmp/a.ovpn", "/tmp/sec");
        expect(ovpn_argv.size() == 8 && ovpn_argv[1] == "convert-config" && ovpn_argv[3] == "ovpn" && ovpn_argv[4] == "--emit-nodes-json", "convert-config ovpn argv");
        auto parsed_ovpn = desktop::parse_convert_ovpn_nodes_json(
            R"({"nodes":[{"tag":"corp-vpn","protocol":"openvpn-client","host":"vpn.example.net","port":1194,"secret_files":["/tmp/sec/ca.pem"],"kdl":"endpoint \"corp-vpn\" type=\"openvpn-client\" {}"}]})");
        expect(parsed_ovpn.ok && parsed_ovpn.nodes.size() == 1 && parsed_ovpn.nodes[0].protocol == "openvpn-client" && parsed_ovpn.nodes[0].kdl.contains("endpoint "), "parse ovpn JSON");

        auto sub_lines = desktop_ui_helpers::decode_subscription_lines("dmxlc3M6Ly9hQGIuY29tOjQ0MwpoeTI6Ly9jQGQubmV0OjQ0Mw==");
        expect(sub_lines.size() == 2 && sub_lines[0] == "vless://a@b.com:443", "base64 subscription decode works");
        auto hosts_rt = desktop_ui_helpers::parse_hosts_csv("router.lan=192.168.1.1, nas.lan = 10.0.0.2");
        expect(hosts_rt.size() == 2 && desktop_ui_helpers::format_hosts_csv(hosts_rt) == "router.lan=192.168.1.1; nas.lan=10.0.0.2",
            "hosts CSV round-trip works");
        auto multi_hosts = desktop_ui_helpers::parse_hosts_csv("dns.lan=1.1.1.1, 8.8.8.8; nas.lan=10.0.0.2");
        expect(multi_hosts.size() == 2 && multi_hosts[0].second == "1.1.1.1, 8.8.8.8", "multi-IP hosts preserved");
    }
}

auto main() -> int {
    try {
        test_workspace_v2_roundtrip_and_0600();
        test_subscription_link_validation();
        test_host_canonical_inbounds_bearer_and_telemetry();
        test_live_switch_tun_and_nontun_and_v2_builders();
        std::println("nexus-desktop-workspace-tests: ALL PASSED");
        return 0;
    } catch (std::exception const& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
