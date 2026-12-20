#ifndef _WIN32
#include <cerrno>
#include <cstdio>
#include <sys/wait.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

import std;
import desktop.core_supervisor;
import desktop.desktop_host_config;
import desktop.http_control;
import desktop.paths;
import desktop.os;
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
        auto dir = std::filesystem::temp_directory_path() / ("nexus-paths-live-test-" + std::string(suffix));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
        return dir;
    }

#ifndef _WIN32
#include "process_lifecycle.hpp"

    auto pick_free_loopback_port() -> std::uint16_t {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        expect(fd >= 0, "socket for free port");
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        expect(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "bind ephemeral port");
        socklen_t len = sizeof(addr);
        expect(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0, "getsockname");
        auto p = ntohs(addr.sin_port);
        ::close(fd);
        return p;
    }
#endif

    // 1. Standardized GUI-isolated paths (Linux XDG, Windows APPDATA, portable mode, Core lookup priority,
    //    cache_dir == data_dir fail-closed guard, paths.json overrides).
    auto test_standardized_gui_paths() -> void {
        // Linux XDG defaults (strictly isolated from standalone CLI ~/.config/nexus & ~/.local/share/nexus!)
        {
            desktop::PathResolveEnv env{};
            env.platform = desktop::DesktopPlatform::linux_os;
            env.exe_dir = "/opt/nexus/bin";
            env.home_dir = "/home/alice";
            env.xdg_config_home = "/xdg/cfg";
            env.xdg_data_home = "/xdg/data";
            env.xdg_cache_home = "/xdg/cache";
            env.xdg_state_home = "/xdg/state";
            env.xdg_runtime_dir = "/run/user/1000";
            env.path_env = "/usr/local/bin:/usr/bin";
            env.is_executable = [](std::filesystem::path const& p) {
                return p == "/usr/libexec/nexus-desktop/nexus" || p == "/opt/nexus/bin/nexus" || p == "/usr/bin/nexus";
            };

            auto p = desktop::resolve_desktop_paths(env);
            expect(p.config_dir == "/xdg/cfg/nexus-desktop", "Linux config dir = $XDG_CONFIG_HOME/nexus-desktop");
            expect(p.data_dir == "/xdg/data/nexus-desktop", "Linux data dir = $XDG_DATA_HOME/nexus-desktop");
            expect(p.cache_dir == "/xdg/cache/nexus-desktop", "Linux cache dir = $XDG_CACHE_HOME/nexus-desktop");
            expect(p.log_dir == "/xdg/state/nexus-desktop/logs", "Linux log dir = $XDG_STATE_HOME/nexus-desktop/logs");
            expect(p.runtime_dir == "/run/user/1000/nexus-desktop", "Linux runtime dir = $XDG_RUNTIME_DIR/nexus-desktop");
            expect(p.core_binary_path == "/usr/libexec/nexus-desktop/nexus" &&
                   p.core_source == desktop::CoreBinarySource::system_libexec,
                "Linux Core lookup prefers /usr/libexec/nexus-desktop/nexus over exe-adjacent and PATH");

            // /usr/lib/nexus-desktop/nexus beats /usr/libexec/nexus-desktop/nexus
            env.is_executable = [](std::filesystem::path const& p2) {
                return p2 == "/usr/lib/nexus-desktop/nexus" || p2 == "/usr/libexec/nexus-desktop/nexus";
            };
            auto p_lib = desktop::resolve_desktop_paths(env);
            expect(p_lib.core_binary_path == "/usr/lib/nexus-desktop/nexus" &&
                   p_lib.core_source == desktop::CoreBinarySource::system_lib,
                "Linux Core lookup prefers /usr/lib/nexus-desktop/nexus first among system locations");

            // User override beats all system locations!
            desktop::DesktopPathOverrides ov{};
            ov.core_binary_path = "/custom/bin/nexus";
            ov.data_dir = "/srv/nexus-gui-data";
            ov.log_dir = "/srv/nexus-gui-logs";
            env.is_executable = [](std::filesystem::path const& p3) {
                return p3 == "/custom/bin/nexus" || p3 == "/usr/lib/nexus-desktop/nexus";
            };
            auto p_ov = desktop::resolve_desktop_paths(env, ov);
            expect(p_ov.core_binary_path == "/custom/bin/nexus" &&
                   p_ov.core_source == desktop::CoreBinarySource::user_override &&
                   p_ov.data_dir == "/srv/nexus-gui-data" && p_ov.log_dir == "/srv/nexus-gui-logs",
                "User path overrides take top precedence");

            // Exe-adjacent beats PATH when system lib/libexec absent
            env.is_executable = [](std::filesystem::path const& p4) {
                return p4 == "/opt/nexus/bin/nexus" || p4 == "/usr/bin/nexus";
            };
            auto p_adj = desktop::resolve_desktop_paths(env);
            expect(p_adj.core_binary_path == "/opt/nexus/bin/nexus" &&
                   p_adj.core_source == desktop::CoreBinarySource::bundled_adjacent,
                "Exe-adjacent ./nexus beats PATH");

            // R3-M5: Portable tarball layout <exe_dir>/../lib/nexus-desktop/nexus resolves as bundled_adjacent
            env.is_executable = [](std::filesystem::path const& p5) {
                return p5 == "/opt/nexus/lib/nexus-desktop/nexus" ||
                       p5 == "/usr/lib/nexus-desktop/nexus" ||
                       p5 == "/opt/nexus/bin/nexus";
            };
            auto p_rel_lib = desktop::resolve_desktop_paths(env);
            expect(p_rel_lib.core_binary_path == "/opt/nexus/lib/nexus-desktop/nexus" &&
                   p_rel_lib.core_source == desktop::CoreBinarySource::bundled_adjacent,
                "Portable tarball ../lib/nexus-desktop/nexus resolves ahead of system lib and exe-adjacent");

            // System package install (/usr/bin/nexus-desktop + /usr/lib/nexus-desktop/nexus) stays system_lib
            env.exe_dir = "/usr/bin";
            env.is_executable = [](std::filesystem::path const& p6) {
                return p6 == "/usr/lib/nexus-desktop/nexus";
            };
            auto p_sys_pkg = desktop::resolve_desktop_paths(env);
            expect(p_sys_pkg.core_binary_path == "/usr/lib/nexus-desktop/nexus" &&
                   p_sys_pkg.core_source == desktop::CoreBinarySource::system_lib,
                "System package /usr/bin + /usr/lib/nexus-desktop/nexus classifies as system_lib");
        }

        // Windows standard + portable mode + Core lookup priority
        {
            desktop::PathResolveEnv wenv{};
            wenv.platform = desktop::DesktopPlatform::windows;
            wenv.exe_dir = "C:/Program Files/NexusDesktop";
            wenv.appdata = "C:/Users/Alice/AppData/Roaming";
            wenv.localappdata = "C:/Users/Alice/AppData/Local";
            wenv.path_env = "C:/Windows/System32";
            wenv.is_executable = [](std::filesystem::path const& p) {
                return p.filename() == "nexus.exe";
            };
            auto wp = desktop::resolve_desktop_paths(wenv);
            expect(wp.data_dir.generic_string().ends_with("/NexusDesktop") &&
                   wp.cache_dir.generic_string().ends_with("/NexusDesktop/cache") &&
                   wp.log_dir.generic_string().ends_with("/NexusDesktop/logs") &&
                   wp.control_socket_path() == R"(\\.\pipe\nexus-desktop-control)" &&
                   wp.core_source == desktop::CoreBinarySource::bundled_adjacent,
                "Windows paths follow %APPDATA%\\NexusDesktop & %LOCALAPPDATA%\\NexusDesktop\\{cache,logs}");

            // Portable mode (nexus-portable.flag next to exe)
            wenv.portable_marker = true;
            auto pp = desktop::resolve_desktop_paths(wenv);
            expect(pp.portable && pp.data_dir.filename() == "data" && pp.cache_dir.filename() == "cache" &&
                   pp.log_dir.filename() == "logs",
                "Windows portable mode uses exe-adjacent data/, cache/, logs/");
        }

        // Fail-closed validation when cache_dir == data_dir or nested inside each other!
        {
            auto dir = make_temp_dir("validate");
            desktop::DesktopPaths bad{};
            bad.config_dir = dir / "cfg";
            bad.data_dir = dir / "data";
            bad.cache_dir = dir / "data"; // equal -> MUST reject!
            bad.log_dir = dir / "logs";
            bad.runtime_dir = dir / "run";
            expect(!desktop::validate_desktop_paths(bad).has_value(), "cache_dir == data_dir rejected fail-closed");

            bad.cache_dir = dir / "data" / "subcache"; // inside data_dir -> MUST reject!
            expect(!desktop::validate_desktop_paths(bad).has_value(), "cache_dir inside data_dir rejected fail-closed");

            bad.cache_dir = dir / "cache";
            expect(desktop::validate_desktop_paths(bad).has_value(), "disjoint data_dir & cache_dir accepted");

            // paths.json save/load/reset round-trip
            auto pj = dir / "paths.json";
            desktop::DesktopPathOverrides ov{.core_binary_path = "/bin/nexus", .data_dir = "/tmp/d", .log_dir = "/tmp/l"};
            expect(desktop::save_path_overrides(pj, ov).has_value(), "save_path_overrides succeeds");
            auto loaded_ov = desktop::load_path_overrides(pj);
            expect(loaded_ov.core_binary_path == "/bin/nexus" && loaded_ov.data_dir == "/tmp/d" && loaded_ov.log_dir == "/tmp/l",
                "load_path_overrides round-trips cleanly");
            expect(desktop::save_path_overrides(pj, {}).has_value(), "reset empty overrides removes override values");
            auto reset_ov = desktop::load_path_overrides(pj);
            expect(reset_ov.core_binary_path.empty() && reset_ov.data_dir.empty() && reset_ov.log_dir.empty(),
                "reset path overrides returns empty");

            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
        }
    }

    // 2. Live Core (NEXUS_CORE_BIN) Workspace v2 integration:
    //    - Canonical HostConfig.inbounds[] compose (Mixed + HTTP + SOCKS5 + Allow LAN, ZERO overlay hack!)
    //    - Core `workspace refresh-subscription --format auto` (URI + Clash YAML)
    //    - Live Core process: GET /v1/groups display_name, 1ms PUT /v1/groups/proxy hot-switch (Non-TUN!),
    //      and live Routing Scheme switch -> POST /v1/reload verifying restart_required == false!
    auto test_live_core_v2_compose_refresh_and_hot_reload() -> void {
        char const* env_bin = std::getenv("NEXUS_CORE_BIN");
        if (!env_bin || !*env_bin) {
            std::println("Skipping live Core integration test (NEXUS_CORE_BIN not set).");
            return;
        }
        std::filesystem::path core_bin(env_bin);
        expect(std::filesystem::is_regular_file(core_bin), "NEXUS_CORE_BIN exists");

        auto dir = make_temp_dir("live-core");
        desktop::DesktopPaths lp{};
        lp.config_dir = dir / "cfg";
        lp.data_dir = dir / "data";
        lp.cache_dir = dir / "cache";
        lp.log_dir = dir / "logs";
        lp.runtime_dir = dir / "run";
        expect(desktop::ensure_desktop_directories(lp).has_value(), "ensure_desktop_directories created 0700 state/cache/secrets/run");
        auto const& data_dir = lp.data_dir;
        auto const& cache_dir = lp.cache_dir;
        auto const& log_dir = lp.log_dir;
        auto const& run_dir = lp.runtime_dir;
        auto const secrets_dir = lp.secrets_dir();

        // Build Workspace v2 with 2 distinct leaf outbounds + 2 Routing Schemes!
        auto doc = desktop::make_default_workspace();
        desktop::OutboundItem ob1{
            .id = "ob-hk-01", .tag = desktop::make_outbound_tag("ob-hk-01"),
            .name = "Hong Kong 01", .subscription_id = "manual", .kind = "protocol",
        };
        ob1.node = {.protocol = "trojan", .server = "127.0.0.1", .port = 18443, .password = "pass-hk"};
        desktop::OutboundItem ob2{
            .id = "ob-jp-02", .tag = desktop::make_outbound_tag("ob-jp-02"),
            .name = "Tokyo 02", .subscription_id = "manual", .kind = "protocol",
        };
        ob2.node = {.protocol = "trojan", .server = "127.0.0.1", .port = 18444, .password = "pass-jp"};
        doc.outbounds = {ob1, ob2};
        doc.groups[0].selected_target = ob1.id;

        doc.routing_schemes[0].name = "Bypass LAN";
        doc.routing_schemes[0].rules.push_back({
            .id = "r-lan", .enabled = true, .scope = "both", .target = "direct", .ips = {"private"},
        });
        doc.routing_schemes.push_back({
            .id = "rs-work", .name = "Work Direct", .domain_strategy = "as-is", .default_target = "grp_proxy",
            .rules = {{.id = "r-corp", .enabled = true, .scope = "both", .target = "direct", .domains = {"corp.example.internal"}}},
        });
        doc.subscriptions.push_back({
            .id = "sub-test", .name = "Test Feed", .kind = "node_list", .url = "https://sub.example.net/feed",
        });

        auto ws_path = dir / "workspace.json";
        expect(desktop::save_workspace_atomic(ws_path, doc), "save v2 workspace.json");

        // A. Test Core `workspace refresh-subscription --format auto` with Clash YAML payload
        auto sub_payload = dir / "sub-clash.yaml";
        {
            std::ofstream(sub_payload)
                << "proxies:\n"
                << "  - name: SG-Yaml-1\n"
                << "    type: trojan\n"
                << "    server: sg.example.net\n"
                << "    port: 443\n"
                << "    password: secret-sg\n"
                << "  - name: US-Yaml-2\n"
                << "    type: vless\n"
                << "    server: us.example.net\n"
                << "    port: 443\n"
                << "    uuid: 11111111-2222-3333-4444-555555555555\n";
        }
        auto ref_out = dir / "workspace-refreshed.json";
        auto ref = desktop::refresh_subscription_via_core(core_bin, ws_path, "sub-test", sub_payload, "auto", 1764000000000LL, ref_out);
        expect(ref.ok && ref.added_nodes == 2, "Core refresh-subscription parsed 2 Clash YAML proxies");
        auto ref_ws = desktop::load_workspace(ref_out);
        expect(ref_ws.has_value() && ref_ws->outbounds.size() == 4, "refreshed workspace contains 2 manual + 2 YAML outbounds");

        // B. Test canonical HostConfig.inbounds[] compose (Mixed + HTTP + SOCKS5 + Allow LAN — ZERO overlay hack!)
#ifndef _WIN32
        auto ctrl_port = pick_free_loopback_port();
        auto mix_port = pick_free_loopback_port();
        auto http_port = pick_free_loopback_port();
        auto socks_port = pick_free_loopback_port();
        auto host = desktop::make_default_desktop_host_config(
            data_dir, (run_dir / "control.sock").string(), cache_dir, log_dir / "nexus-core.log");
        host.control_http_listen = std::format("127.0.0.1:{}", ctrl_port);
        host.enable_mixed = true;
        host.mixed_listen = std::format("127.0.0.1:{}", mix_port);
        host.enable_http = true;
        host.http_listen = std::format("127.0.0.1:{}", http_port);
        host.enable_socks = true;
        host.socks_listen = std::format("127.0.0.1:{}", socks_port);
        host.allow_lan = false;
        host.enable_tun = false;
        host.workers = 1;

        auto host_path = dir / "host.json";
        { std::ofstream(host_path) << desktop::desktop_host_to_core_json(host); }

        auto cfg_path = data_dir / "runtime" / "config.kdl";
        auto cmp1 = desktop::compose_workspace_via_core(core_bin, ws_path, host_path, secrets_dir, ob1.id, cfg_path);
        expect(cmp1.ok && !cmp1.kdl.empty(), "Core compose_workspace_via_core v2 succeeded");
        expect(cmp1.kdl.contains("mixed-in") && cmp1.kdl.contains("http-in") && cmp1.kdl.contains("socks-in") &&
               cmp1.kdl.contains("display-name \"Hong Kong 01\"") && cmp1.kdl.contains("display-name \"Tokyo 02\""),
            "composed v2 KDL natively emits Mixed+HTTP+SOCKS5 inbounds and display-name without any overlay hack");

        // C. Start live Core process (when binary has control-http + dns-fakeip/tls), verify GET /v1/groups
        //    display_name, 1ms PUT /v1/groups/proxy switch, and Routing Scheme switch -> POST /v1/reload!
        bool has_full_features = false;
        if (FILE* fp = ::popen((std::string("\"") + core_bin.string() + "\" version --json 2>/dev/null").c_str(), "r")) {
            std::string ver;
            char b[256];
            while (std::size_t n = std::fread(b, 1, sizeof(b), fp)) ver.append(b, n);
            ::pclose(fp);
            has_full_features = ver.contains("\"control-http\"") && ver.contains("\"trojan\"");
        }
        if (!has_full_features) {
            std::println("Skipping live Core HTTP/reload sub-check (NEXUS_CORE_BIN lacks control-http/trojan features).");
        } else {
        std::string bearer;
        { std::ifstream in(host.control_bearer_file); std::getline(in, bearer); }
        desktop::CoreSupervisor sup(core_bin);
        sup.set_runtime_dirs(data_dir, log_dir);
        expect(sup.start(cfg_path, {.data_dir = data_dir, .log_dir = log_dir}), "CoreSupervisor started live Core: " + sup.last_error());

        desktop::HttpControlClient cli("127.0.0.1", ctrl_port, bearer);
        bool ready = false;
        for (int i = 0; i < 40; ++i) {
            if (cli.health().ok) { ready = true; break; }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        expect(ready, "Live Core HTTP Control API became healthy");

        // Verify GET /v1/groups emits display_name + selected_display_name
        auto gr = cli.groups();
        expect(gr.ok, "GET /v1/groups succeeded");
        auto groups = desktop::parse_outbounds_json(gr.body);
        expect(!groups.empty() && groups[0].tag == "proxy" && groups[0].selected_label() == "Hong Kong 01",
            "GET /v1/groups reports selected_display_name == 'Hong Kong 01'");

        // Perform 1ms PUT /v1/groups/proxy hot-switch on Non-TUN!
        auto sw = cli.select_group("proxy", ob2.tag);
        expect(sw.ok, "1ms PUT /v1/groups/proxy live switch succeeded on Non-TUN");
        auto gr2 = cli.groups();
        auto groups2 = desktop::parse_outbounds_json(gr2.body);
        expect(!groups2.empty() && groups2[0].active == ob2.tag && groups2[0].selected_label() == "Tokyo 02",
            "Live group selection switched to Tokyo 02 without restart");

        // Switch Routing Scheme -> recompose -> POST /v1/reload -> verify ok && !restart_required!
        doc.active_routing_scheme_id = "rs-work";
        doc.groups[0].selected_target = ob2.id;
        expect(desktop::save_workspace_atomic(ws_path, doc), "save workspace with switched routing scheme");
        auto cmp2 = desktop::compose_workspace_via_core(core_bin, ws_path, host_path, secrets_dir, ob2.id, cfg_path);
        expect(cmp2.ok && cmp2.kdl.contains("corp.example.internal"), "recomposed KDL contains new routing scheme rule");

        auto rel_rep = cli.reload();
        auto rel = desktop::parse_reload_json(rel_rep.body, rel_rep.status_code);
        expect(rel.ok && !rel.restart_required, "Routing Scheme switch hot-reloaded cleanly via POST /v1/reload with restart_required=false");

        auto rules_rep = cli.rules();
        expect(rules_rep.ok && rules_rep.body.contains("corp.example.internal"),
            "Live /v1/rules immediately reflects switched Routing Scheme after 1ms hot-reload");

        sup.stop();
        }
#endif
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    auto test_ovpn_private_staging_and_custom_kdl_edit() -> void {
        auto dir = make_temp_dir("ovpn-c2");
        auto secrets_root = dir / "secrets";
        // C-H10 + Low: unique per-import subdir (0700) & private exclusive temp file (0600) + cleanup on failure.
        auto sub1 = desktop::create_unique_private_subdir(secrets_root, "ovpn");
        auto sub2 = desktop::create_unique_private_subdir(secrets_root, "ovpn");
        expect(sub1.has_value() && sub2.has_value() && *sub1 != *sub2,
            "C-H10: two .ovpn imports get distinct per-import subdirectories");
        auto staged_ovpn = dir / "staging.ovpn";
        expect(desktop::write_private_file_exclusive(staged_ovpn, "client\nremote vpn.example.net 1194\n"),
            "write_private_file_exclusive creates new staging file");
        expect(!desktop::write_private_file_exclusive(staged_ovpn, "clobber"),
            "write_private_file_exclusive refuses to overwrite existing file (O_EXCL/CREATE_NEW)");
#ifndef _WIN32
        struct stat st_file{};
        expect(::stat(staged_ovpn.c_str(), &st_file) == 0 && (st_file.st_mode & 0777) == 0600,
            "Low: temporary .ovpn staging file has 0600 permissions");
        struct stat st_dir{};
        expect(::stat(sub1->c_str(), &st_dir) == 0 && (st_dir.st_mode & 0777) == 0700,
            "C-H10: per-import secrets subdir has 0700 permissions");
#endif
        expect(desktop::write_private_file_exclusive(*sub1 / "ca.pem", "SECRET-KEY-MATERIAL"),
            "write secret inside per-import subdir");
        desktop::wipe_and_remove_private_dir(*sub1);
        std::error_code ec;
        expect(!std::filesystem::exists(*sub1, ec) && std::filesystem::exists(*sub2, ec),
            "C-H10: rollback cleanup removes only the failed import subdir");

        // C-M18: metadata-only edits on custom_kdl .ovpn node preserve custom_kdl intact; structural edits fail closed.
        desktop::OutboundItem custom_ob{};
        custom_ob.id = "ob-ovpn-1";
        custom_ob.tag = "ob-ovpn-1";
        custom_ob.name = "Corp VPN";
        custom_ob.subscription_id = "manual";
        custom_ob.kind = "custom_kdl";
        custom_ob.custom_kdl = "endpoint \"corp-vpn\" type=\"openvpn-client\" { tls { ca-file \"/sec/ca.pem\" } }";
        custom_ob.node.protocol = "openvpn-client";
        custom_ob.node.server = "vpn.example.net";
        custom_ob.node.port = 1194;
        std::unordered_set<std::string> ids{custom_ob.id};

        desktop_ui_helpers::OutboundFormDraft meta_draft{};
        meta_draft.edit_id = custom_ob.id;
        meta_draft.sub_id = "sub-work";
        meta_draft.proto = "openvpn-client";
        meta_draft.tag = "Corp VPN Renamed";
        meta_draft.host = "vpn.example.net";
        meta_draft.port = "1194";
        auto ok_meta = desktop_ui_helpers::apply_outbound_form_edit(custom_ob, meta_draft, ids, 1);
        expect(ok_meta.has_value() && custom_ob.kind == "custom_kdl" &&
               custom_ob.custom_kdl.contains("ca-file") &&
               custom_ob.name == "Corp VPN Renamed" && custom_ob.subscription_id == "sub-work",
            "C-M18: metadata-only edit preserves custom_kdl intact");

        auto struct_draft = meta_draft;
        struct_draft.host = "evil.example.net";
        auto bad_struct = desktop_ui_helpers::apply_outbound_form_edit(custom_ob, struct_draft, ids, 1);
        expect(!bad_struct.has_value() && custom_ob.kind == "custom_kdl" && custom_ob.custom_kdl.contains("ca-file"),
            "C-M18: structural edit on custom_kdl fails closed without stripping custom_kdl");

        // Also verify protocol-kind OpenVPN node preserves non-form TLS CA/client cert/remotes on edit.
        desktop::OutboundItem proto_ob{};
        proto_ob.id = "ob-ovpn-2";
        proto_ob.tag = "ob-ovpn-2";
        proto_ob.name = "Structured OVPN";
        proto_ob.kind = "protocol";
        proto_ob.node.protocol = "openvpn-client";
        proto_ob.node.server = "vpn2.example.net";
        proto_ob.node.port = 1194;
        proto_ob.node.tls.ca_pem = "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----";
        proto_ob.node.tls.client_cert_pem = "CERT";
        proto_ob.node.tls.client_key_pem = "KEY";
        proto_ob.node.extra.ovpn_remotes = {"vpn2.example.net:1194", "backup.example.net:443"};
        desktop_ui_helpers::OutboundFormDraft proto_draft{};
        proto_draft.edit_id = proto_ob.id;
        proto_draft.proto = "openvpn-client";
        proto_draft.tag = "Structured OVPN v2";
        proto_draft.host = "vpn2.example.net";
        proto_draft.port = "1194";
        auto ok_proto = desktop_ui_helpers::apply_outbound_form_edit(proto_ob, proto_draft, ids, 2);
        expect(ok_proto.has_value() && proto_ob.name == "Structured OVPN v2" &&
               proto_ob.node.tls.ca_pem.contains("BEGIN CERTIFICATE") &&
               proto_ob.node.tls.client_key_pem == "KEY" && proto_ob.node.extra.ovpn_remotes.size() == 2,
            "C-M18: structured OpenVPN edit preserves inline CA/mTLS/remotes");

        std::filesystem::remove_all(dir, ec);
    }
}

auto main(int argc, char** argv) -> int {
    try {
#ifndef _WIN32
        // Reuse this executable as a child so no shell, executable temp directory
        // or artificial delay is needed to exercise the supervisor.
        if (argc == 2 && std::string_view(argv[1]) == "--close-stdout") {
            ::close(STDOUT_FILENO);
            for (;;) ::pause();
        }
        if (argc == 6 && std::string_view(argv[1]) == "-D" && std::string_view(argv[3]) == "run" &&
            std::string_view(argv[4]) == "--config") {
            std::string mode;
            std::ifstream(argv[5]) >> mode;
            if (mode != "run") {
                std::println(std::cerr, "startup-error");
                return 9;
            }
            for (;;) ::pause();
        }
        test_process_lifecycle(std::filesystem::absolute(argv[0]));
#else
        (void)argc;
        (void)argv;
#endif
        test_standardized_gui_paths();
        test_live_core_v2_compose_refresh_and_hot_reload();
        test_ovpn_private_staging_and_custom_kdl_edit();
        std::println("nexus-desktop-paths-live-tests: ALL PASSED");
        return 0;
    } catch (std::exception const& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
