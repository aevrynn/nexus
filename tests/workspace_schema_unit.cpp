// Core Workspace v2 Schema unit tests:
// - h2mux preservation in workspace_emit.cpp and kdl_emit.cpp
// - group interrupt_exist_connections & host auto_detect_interface / find_process
// - tls.fragment, tls.record_fragment, tls.ech_query_server_name (and QUIC non-TCP suppression)
// - transport WS max_early_data / early_data_header_name & gRPC keepalive fields
// - minimal v2 workspace defaults + share bundle round-trip
#if !defined(_WIN32)
#include <sys/stat.h>
#endif

import std;
import config;
import config.kdl_common;
import glaze;
import provider;
import provider.kdl_escape;
import provider.secret_file;
import provider.workspace_compose;
#include "endpoint_options.hpp"

namespace {
    auto proxied(config::Config const& cfg, std::string_view library) {
        std::vector<config::TcpProxyOutbound const*> selected;
        for (auto const& outbound : cfg.tcp_proxy_outbounds)
            if (outbound.config.plugin && outbound.config.plugin->library == library)
                selected.push_back(&outbound.config);
        return selected;
    }

    void require(bool cond, std::string_view msg) {
        if (!cond) {
            std::cerr << "FAIL: " << msg << '\n';
            std::exit(1);
        }
    }

    constexpr std::string_view kHostJson = R"({
        "schema_version": 2,
        "platform": "desktop-linux",
        "log_level": "info",
        "inbounds": [
            { "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:7890" }
        ]
    })";

    auto compose_ok(std::string_view ws_json, std::string_view active_id = {}, std::string_view host_json = kHostJson)
        -> std::pair<provider::WorkspaceComposeResult, config::Config> {
        provider::WorkspaceComposeOptions opts{};
        opts.active_profile_id = std::string(active_id);
        auto res = provider::compose_workspace(ws_json, host_json, opts);
        if (!res.ok) {
            std::cerr << "compose_workspace failed:";
            for (auto const& e : res.errors) std::cerr << " " << e;
            std::cerr << "\nKDL:\n" << res.kdl << '\n';
            std::exit(1);
        }
        auto parsed = config::parse_kdl(res.kdl);
        if (!parsed) {
            std::cerr << "config::parse_kdl failed: " << parsed.error() << "\nKDL:\n" << res.kdl << '\n';
            std::exit(1);
        }
        return {std::move(res), std::move(*parsed)};
    }

    auto has_warning(provider::WorkspaceComposeResult const& res, std::string_view needle) -> bool {
        return std::ranges::any_of(res.warnings, [&](auto const& w) { return w.contains(needle); });
    }

    void test_h2mux_preservation() {
        constexpr std::string_view ws = R"({
            "schema_version": 2,
            "outbounds": [
                {
                    "id": "n-h2", "tag": "n-h2", "name": "H2MuxNode", "kind": "protocol",
                    "node": {
                        "protocol": "vless", "server": "h2.example.test", "port": 443,
                        "password": "11111111-2222-3333-4444-555555555555",
                        "tls": { "enabled": true, "sni": "h2.example.test" },
                        "multiplex": { "enabled": true, "protocol": "h2mux", "max_connections": 4, "padding": true }
                    }
                },
                {
                    "id": "n-s2", "tag": "n-s2", "name": "Smux2Node", "kind": "protocol",
                    "node": {
                        "protocol": "vless", "server": "s2.example.test", "port": 443,
                        "password": "11111111-2222-3333-4444-555555555555",
                        "tls": { "enabled": true, "sni": "s2.example.test" },
                        "multiplex": { "enabled": true, "protocol": "smux-v2" }
                    }
                },
                {
                    "id": "n-upper", "tag": "n-upper", "name": "UpperH2", "kind": "protocol",
                    "node": {
                        "protocol": "trojan", "server": "up.example.test", "port": 443,
                        "password": "secret-password",
                        "tls": { "enabled": true, "sni": "up.example.test" },
                        "multiplex": { "enabled": true, "protocol": "H2MUX" }
                    }
                }
            ]
        })";
        auto [res, cfg] = compose_ok(ws, "n-h2");
        require(res.kdl.contains("protocol \"h2mux\""), "workspace emit must preserve h2mux");
        require(res.kdl.contains("protocol \"smux-v2\""), "workspace emit must preserve smux-v2");
        auto const cfg_vless = proxied(cfg, "module:vless");
        require(cfg_vless.size() == 2, "expected 2 vless outbounds");
        require(cfg_vless[0]->multiplex.has_value(), "n-h2 multiplex parsed");
        require(cfg_vless[0]->multiplex->library == "module:h2mux", "n-h2 must select the H2Mux module");
        require(cfg_vless[1]->multiplex && cfg_vless[1]->multiplex->library == "module:smux" &&
                cfg_vless[1]->multiplex->options.nodes().empty(), "n-s2 must use the SMUX module's default wire version");
        auto const cfg_trojan = proxied(cfg, "module:trojan");
        require(cfg_trojan.size() == 1 && cfg_trojan[0]->multiplex.has_value(),
                "trojan multiplex parsed");
        require(cfg_trojan[0]->multiplex->library == "module:h2mux",
                "uppercase H2MUX must normalize to h2mux");

        // Also verify provider::emit_outbound_kdl (kdl_emit.cpp) preserves h2mux and smux-v2.
        provider::SecretWriter writer = [](std::string_view hint, std::string_view)
            -> std::expected<std::string, std::string> { return "/tmp/sec-" + std::string(hint); };
        provider::ParsedProxy p{};
        p.tag = "kdl-h2";
        p.protocol = provider::ProxyProtocol::vless;
        p.host = "kdl.example.test";
        p.port = 443;
        p.secret = "11111111-2222-3333-4444-555555555555";
        p.tls_enabled = true;
        p.sni = "kdl.example.test";
        p.mux_enabled = true;
        p.mux_protocol = "h2mux";
        auto kdl = provider::emit_outbound_kdl(p, writer, {});
        require(kdl.has_value() && kdl->contains("protocol \"h2mux\""), "kdl_emit must preserve h2mux");
        p.mux_protocol = "smux-v2";
        auto kdl2 = provider::emit_outbound_kdl(p, writer, {});
        require(kdl2.has_value() && kdl2->contains("protocol \"smux-v2\""), "kdl_emit must preserve smux-v2");
        p.mux_protocol = "yamux";
        auto kdl_bad = provider::emit_outbound_kdl(p, writer, {});
        require(!kdl_bad.has_value() && kdl_bad.error().contains("unsupported multiplex protocol"),
                "kdl_emit must reject unsupported multiplex protocol");
        constexpr std::string_view ws_bad_mux = R"({
            "schema_version": 2,
            "outbounds": [{
                "id": "n-bad", "tag": "n-bad", "name": "BadMux", "kind": "protocol",
                "node": {
                    "protocol": "vless", "server": "bad.example.test", "port": 443,
                    "password": "11111111-2222-3333-4444-555555555555",
                    "tls": { "enabled": true, "sni": "bad.example.test" },
                    "multiplex": { "enabled": true, "protocol": "yamux" }
                }
            }]
        })";
        provider::WorkspaceComposeOptions bad_opts{};
        bad_opts.active_profile_id = "n-bad";
        auto bad_res = provider::compose_workspace(ws_bad_mux, kHostJson, bad_opts);
        require(!bad_res.ok, "compose_workspace must reject unsupported multiplex protocol");
    }

    void test_group_and_host_flags() {
        constexpr std::string_view ws = R"({
            "schema_version": 2,
            "outbounds": [
                {
                    "id": "n1", "tag": "n1", "name": "Node1", "kind": "protocol",
                    "node": {
                        "protocol": "vless", "server": "n1.example.test", "port": 443,
                        "password": "11111111-2222-3333-4444-555555555555",
                        "tls": { "enabled": true, "sni": "n1.example.test" }
                    }
                }
            ],
            "groups": [
                {
                    "id": "grp_proxy", "tag": "proxy", "name": "Proxy", "mode": "selector",
                    "filters": [{ "subscription_id": "*" }]
                },
                {
                    "id": "pg-int", "tag": "pg-int", "name": "InterruptGroup", "mode": "url-test",
                    "static_members": ["n1"],
                    "interrupt_exist_connections": true
                }
            ],
            "routing_schemes": [
                { "id": "rp1", "name": "Default", "default_target": "pg-int", "rules": [] }
            ],
            "active_routing_scheme_id": "rp1"
        })";
        constexpr std::string_view host_flags = R"({
            "schema_version": 2,
            "platform": "desktop-linux",
            "auto_detect_interface": true,
            "find_process": true,
            "inbounds": [{ "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:7890" }]
        })";
        auto [res, cfg] = compose_ok(ws, "pg-int", host_flags);
        require(res.kdl.contains("interrupt-exist-connections #true"), "missing interrupt-exist-connections");
        require(res.kdl.contains("auto-detect-interface #true"), "missing auto-detect-interface");
        require(res.kdl.contains("find-process #true"), "missing find-process");
        require(cfg.defaults.auto_detect_interface, "parsed defaults.auto_detect_interface must be true");
        require(cfg.defaults.find_process, "parsed defaults.find_process must be true");
        bool found_int = std::ranges::any_of(cfg.selectors, [](auto const& s) { return s.interrupt_exist_connections; });
        require(found_int, "parsed group interrupt_exist_connections must be true");
    }

    void test_tls_fragment_and_ech_query_sni() {
        constexpr std::string_view ws = R"({
            "schema_version": 2,
            "outbounds": [
                {
                    "id": "n-frag", "tag": "n-frag", "name": "FragOnly", "kind": "protocol",
                    "node": {
                        "protocol": "vless", "server": "f1.example.test", "port": 443,
                        "password": "11111111-2222-3333-4444-555555555555",
                        "tls": { "enabled": true, "sni": "f1.example.test", "fragment": true }
                    }
                },
                {
                    "id": "n-both", "tag": "n-both", "name": "FragAndRec", "kind": "protocol",
                    "node": {
                        "protocol": "trojan", "server": "f2.example.test", "port": 443,
                        "password": "secret-password",
                        "tls": { "enabled": true, "sni": "f2.example.test", "fragment": true, "record_fragment": true }
                    }
                },
                {
                    "id": "n-rec", "tag": "n-rec", "name": "RecOnly", "kind": "protocol",
                    "node": {
                        "protocol": "anytls", "server": "f3.example.test", "port": 443,
                        "password": "secret-password",
                        "tls": { "enabled": true, "sni": "f3.example.test", "fragment": false, "record_fragment": true }
                    }
                },
                {
                    "id": "n-quic", "tag": "n-quic", "name": "Hy2NoFrag", "kind": "protocol",
                    "node": {
                        "protocol": "hysteria2", "server": "hy2.example.test", "port": 443,
                        "password": "secret-password",
                        "tls": { "enabled": true, "sni": "hy2.example.test", "alpn": ["h3"], "fragment": true, "record_fragment": true }
                    }
                }
            ]
        })";
        auto [res, cfg] = compose_ok(ws, "n-frag");
        require(res.kdl.contains("tls-fragment #true"), "vless fragment-only must emit tls-fragment #true");
        require(!res.kdl.contains("alpn"), "fixed H3 ALPN must not be emitted");
        require(has_warning(res, "tls.fragment unsupported on outbound"), "QUIC outbound must warn & skip tls-fragment");
        auto const cfg_vless = proxied(cfg, "module:vless");
        require(cfg_vless.size() == 1 && cfg_vless[0]->tls->tls_fragment.enabled &&
                !cfg_vless[0]->tls->tls_fragment.record_fragment, "vless tls_fragment parsed");
        auto const cfg_trojan = proxied(cfg, "module:trojan");
        require(cfg_trojan.size() == 1 && cfg_trojan[0]->tls->tls_fragment.enabled &&
                cfg_trojan[0]->tls->tls_fragment.record_fragment, "trojan tls_fragment + record_fragment parsed");
        auto const cfg_anytls = proxied(cfg, "module:anytls");
        require(cfg_anytls.size() == 1 && !cfg_anytls[0]->tls->tls_fragment.enabled &&
                cfg_anytls[0]->tls->tls_fragment.record_fragment, "anytls record-fragment-only parsed");

#ifdef NEXUS_DNS_RESPONSE
        constexpr std::string_view ws_ech = R"({
            "schema_version": 2,
            "outbounds": [
                {
                    "id": "n-ech", "tag": "n-ech", "name": "EchQsn", "kind": "protocol",
                    "node": {
                        "protocol": "vless", "server": "ech.example.test", "port": 443,
                        "password": "11111111-2222-3333-4444-555555555555",
                        "tls": {
                            "enabled": true, "sni": "ech.example.test",
                            "ech_mode": "dns", "ech_query_server_name": "public.example.net"
                        }
                    }
                },
                {
                    "id": "n-ech-bad", "tag": "n-ech-bad", "name": "EchBadIp", "kind": "protocol",
                    "node": {
                        "protocol": "trojan", "server": "ech2.example.test", "port": 443,
                        "password": "secret-password",
                        "tls": {
                            "enabled": true, "sni": "ech2.example.test",
                            "ech_mode": "dns", "ech_query_server_name": "1.2.3.4"
                        }
                    }
                }
            ]
        })";
        auto [ech_res, ech_cfg] = compose_ok(ws_ech, "n-ech");
        require(ech_res.kdl.contains("ech-query-server-name \"public.example.net\""), "missing ech-query-server-name");
        require(has_warning(ech_res, "ignored invalid ech_query_server_name"), "IP ech_query_server_name must warn");
        auto const ech_cfg_vless = proxied(ech_cfg, "module:vless");
        require(ech_cfg_vless.size() == 1 && ech_cfg_vless[0]->tls->ech.dns &&
                ech_cfg_vless[0]->tls->ech.query_server_name == "public.example.net",
                "parsed ech.query_server_name mismatch");
        auto const ech_cfg_trojan = proxied(ech_cfg, "module:trojan");
        require(ech_cfg_trojan.size() == 1 && ech_cfg_trojan[0]->tls->ech.query_server_name.empty(),
                "invalid IP ech_query_server_name must not be emitted");
#endif
    }

    void test_transport_ws_early_data_and_grpc_keepalive() {
        constexpr std::string_view ws = R"({
            "schema_version": 2,
            "outbounds": [
                {
                    "id": "n-ws", "tag": "n-ws", "name": "WsEarly", "kind": "protocol",
                    "node": {
                        "protocol": "vless", "server": "ws.example.test", "port": 443,
                        "password": "11111111-2222-3333-4444-555555555555",
                        "tls": { "enabled": true, "sni": "ws.example.test" },
                        "transport": {
                            "type": "ws", "host": "ws.example.test", "path": "/ray",
                            "max_early_data": 2048,
                            "early_data_header_name": "Sec-WebSocket-Protocol"
                        }
                    }
                },
                {
                    "id": "n-ws-clamp", "tag": "n-ws-clamp", "name": "WsClamp", "kind": "protocol",
                    "node": {
                        "protocol": "vless", "server": "ws2.example.test", "port": 443,
                        "password": "11111111-2222-3333-4444-555555555555",
                        "tls": { "enabled": true, "sni": "ws2.example.test" },
                        "transport": {
                            "type": "websocket", "path": "/ed",
                            "max_early_data": 99999,
                            "early_data_header_name": "Host"
                        }
                    }
                },
                {
                    "id": "n-hu", "tag": "n-hu", "name": "HttpUpgradeNoEd", "kind": "protocol",
                    "node": {
                        "protocol": "vless", "server": "hu.example.test", "port": 443,
                        "password": "11111111-2222-3333-4444-555555555555",
                        "tls": { "enabled": true, "sni": "hu.example.test" },
                        "transport": {
                            "type": "httpupgrade", "path": "/hu",
                            "max_early_data": 2048,
                            "early_data_header_name": "Sec-WebSocket-Protocol"
                        }
                    }
                },
                {
                    "id": "n-grpc", "tag": "n-grpc", "name": "GrpcKeepalive", "kind": "protocol",
                    "node": {
                        "protocol": "vless", "server": "gr.example.test", "port": 443,
                        "password": "11111111-2222-3333-4444-555555555555",
                        "tls": { "enabled": true, "sni": "gr.example.test" },
                        "transport": {
                            "type": "grpc", "service_name": "tun", "authority": "gr.example.test",
                            "grpc_idle_timeout_ms": 30000,
                            "grpc_ping_timeout_ms": 10000,
                            "grpc_permit_without_stream": true
                        }
                    }
                }
            ]
        })";
        auto [res, cfg] = compose_ok(ws, "n-ws");
        require(has_warning(res, "ignored invalid early_data_header_name"), "forbidden Host header must warn");
        auto const cfg_vless = proxied(cfg, "module:vless");
        require(cfg_vless.size() == 4, "expected 4 vless outbounds");
        auto const& ws_t = cfg_vless[0]->transport;
        require(ws_t && ws_t->library == "module:websocket", "WebSocket module selected");
        endpoint_options::Fields ws_fields{ws_t->options, ws_t->options.nodes()};
        require(ws_fields.number("max-early-data") == 2048 &&
                ws_fields.text("early-data-header-name") == "Sec-WebSocket-Protocol", "WS early data forwarded");
        auto const& ws2_t = cfg_vless[1]->transport;
        require(ws2_t && ws2_t->library == "module:websocket", "second WebSocket module selected");
        endpoint_options::Fields ws2_fields{ws2_t->options, ws2_t->options.nodes()};
        require(ws2_fields.number("max-early-data") == 8192 && !ws2_fields.find("early-data-header-name"),
                "WS early data clamped to 8192 & invalid header omitted");
        auto const& hu_t = cfg_vless[2]->transport;
        require(hu_t && hu_t->library == "module:httpupgrade", "HTTP Upgrade module selected");
        endpoint_options::Fields hu_fields{hu_t->options, hu_t->options.nodes()};
        require(!hu_fields.find("max-early-data") && !hu_fields.find("early-data-header-name"),
                "httpupgrade must not emit WS early data");
        auto const& gr_t = cfg_vless[3]->http_tunnel;
        require(gr_t && gr_t->library == "module:grpc" &&
                res.kdl.contains("idle-timeout-ms 30000") && res.kdl.contains("ping-timeout-ms 10000") &&
                res.kdl.contains("permit-without-stream #true"), "gRPC keepalive fields projected");
    }

    void test_minimal_v2_defaults_and_share_roundtrip() {
        constexpr std::string_view min_ws = R"({
            "schema_version": 2,
            "outbounds": [
                {
                    "id": "min1", "tag": "min1", "name": "Minimal", "kind": "protocol",
                    "node": {
                        "protocol": "vless", "server": "min.example.test", "port": 443,
                        "password": "11111111-2222-3333-4444-555555555555",
                        "tls": { "enabled": true, "sni": "min.example.test" }
                    }
                }
            ]
        })";
        auto [res, cfg] = compose_ok(min_ws, "min1");
        require(!res.kdl.contains("tls-fragment"), "minimal must not emit tls-fragment");
        require(!res.kdl.contains("interrupt-exist-connections"), "minimal must not emit interrupt-exist-connections");
        require(!res.kdl.contains("auto-detect-interface"), "minimal must not emit auto-detect-interface");
        require(!res.kdl.contains("find-process"), "minimal must not emit find-process");
        require(!cfg.defaults.auto_detect_interface && !cfg.defaults.find_process, "minimal defaults false");

        // Share export/import round-trip preserves fields automatically via Glaze reflection.
        constexpr std::string_view full_ws = R"({
            "schema_version": 2,
            "outbounds": [
                {
                    "id": "s1", "tag": "s1", "name": "ShareNode", "kind": "protocol",
                    "node": {
                        "protocol": "vless", "server": "sh.example.test", "port": 443,
                        "password": "11111111-2222-3333-4444-555555555555",
                        "tls": { "enabled": true, "sni": "sh.example.test", "fragment": true, "record_fragment": true },
                        "transport": { "type": "grpc", "service_name": "s", "grpc_idle_timeout_ms": 15000, "grpc_permit_without_stream": true },
                        "multiplex": { "enabled": true, "protocol": "h2mux" }
                    }
                }
            ]
        })";
        auto exp = provider::export_workspace_share(full_ws, {"s1"});
        require(exp.ok && exp.exported_count == 1, "share export ok");
        auto imp = provider::import_workspace_share(R"({"schema_version":2,"outbounds":[]})", exp.uri);
        require(imp.ok && imp.imported_ids.size() == 1, "share import ok");
        auto [imp_res, _] = compose_ok(imp.workspace_json, imp.imported_ids[0]);
        require(imp_res.kdl.contains("record-fragment #true"), "share roundtrip preserves record_fragment");
        require(imp_res.kdl.contains("idle-timeout-ms 15000"), "share roundtrip preserves grpc_idle_timeout_ms");
        require(imp_res.kdl.contains("permit-without-stream #true"), "share roundtrip preserves grpc_permit_without_stream");
        require(imp_res.kdl.contains("protocol \"h2mux\""), "share roundtrip preserves h2mux");
    }
}

#include "workspace_security_audit_tests.hpp"
#include "workspace_edge_audit_tests.hpp"

auto main() -> int {
    std::string json = R"({"text":"汉字, quoted \" and escaped \n"})";
    auto const* storage = json.data();
    auto original = json;
    provider::sanitize_json_payload(json);
    require(json.data() == storage && json == original, "valid UTF-8 stays in place");
    json = "{\n\"text\":\"A\x01\xff" "B\t\"}";
    provider::sanitize_json_payload(json);
    require(json == "{\n\"text\":\"A\\u0001\xef\xbf\xbd" "B\\u0009\"}", "replace invalid bytes and escape string controls");
    test_h2mux_preservation();
    test_group_and_host_flags();
    test_tls_fragment_and_ech_query_sni();
    test_transport_ws_early_data_and_grpc_keepalive();
    test_minimal_v2_defaults_and_share_roundtrip();
    test_c1_workspace_http_clients_and_direct_alias();
    test_c1_workspace_ovpn_wg_tailscale_roundtrip();
    test_c1_secret_rollback_and_apple_schema_and_kdl_escape();
    test_r2_workspace_predicates_and_http_clients();
    test_r2_workspace_ovpn_and_explicit_direct_detour();
    test_r2_workspace_sync_custom_kdl_secrets_and_parent_symlink();
    std::cout << "workspace_schema_unit OK\n";
    return 0;
}
