#ifndef _WIN32
#include <sys/stat.h>
#endif

import std;
import desktop.desktop_host_config;
import desktop.share_link;
import desktop.telemetry_store;
import desktop.workspace_composer;
import desktop.workspace_edit;
import desktop.workspace_models;
import desktop.workspace_store;
import desktop.workspace_sync;

namespace {
    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) throw std::runtime_error(std::string(msg));
    }

    auto make_temp_dir(std::string_view suffix) -> std::filesystem::path {
        auto dir = std::filesystem::temp_directory_path() / ("nexus-ws-sync-test-" + std::string(suffix));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
        return dir;
    }

    auto test_webdav_url_validation() -> void {
        expect(desktop::validate_webdav_url("https://dav.example.net/nexus/").has_value(), "HTTPS WebDAV accepted");
        expect(desktop::validate_webdav_url("http://127.0.0.1:8080/dav/").has_value(), "loopback IPv4 HTTP accepted for tests");
        expect(desktop::validate_webdav_url("http://localhost:8080/dav/").has_value(), "localhost HTTP accepted for tests");
        expect(desktop::validate_webdav_url("http://[::1]:8080/dav/").has_value(), "loopback IPv6 HTTP accepted for tests");
        expect(desktop::validate_webdav_url("http://[0::1]:8080/dav/").has_value(), "non-canonical IPv6 loopback [0::1] accepted");
        expect(desktop::validate_webdav_url("http://[0000::0001]:8080/dav/").has_value(), "expanded IPv6 loopback [0000::0001] accepted");
        expect(desktop::validate_webdav_url("http://[::0.0.0.1]:8080/dav/").has_value(), "mixed IPv6 loopback [::0.0.0.1] accepted");
        expect(desktop::validate_webdav_url("http://[0::0.0.0.1]:8080/dav/").has_value(), "mixed IPv6 loopback [0::0.0.0.1] accepted");
        expect(desktop::validate_webdav_url("http://[0:0:0:0:0:0:0.0.0.1]:8080/dav/").has_value(), "expanded mixed IPv6 loopback accepted");
        expect(!desktop::validate_webdav_url("http://[::]:8080/dav/").has_value(), "wildcard IPv6 [::] rejected for plaintext HTTP");
        expect(!desktop::validate_webdav_url("http://[::0.0.0.0]:8080/dav/").has_value(), "mixed wildcard IPv6 [::0.0.0.0] rejected");
        expect(!desktop::validate_webdav_url("http://[::0.0.0.2]:8080/dav/").has_value(), "mixed non-loopback IPv6 [::0.0.0.2] rejected");
        expect(!desktop::validate_webdav_url("http://[::ffff:127.0.0.1]:8080/dav/").has_value(), "IPv4-mapped [::ffff:127.0.0.1] rejected");
        expect(!desktop::validate_webdav_url("http://[0:0:0:0:0:0:0:0.0.0.1]:8080/dav/").has_value(), "9-group mixed IPv6 rejected");
        expect(!desktop::validate_webdav_url("http://[0:0:0:0:0:0::0.0.0.1]:8080/dav/").has_value(), "zero-compression :: mixed IPv6 rejected");
        expect(!desktop::validate_webdav_url("http://[::01.0.0.1]:8080/dav/").has_value(), "leading-zero IPv4 octet in mixed IPv6 rejected");
        expect(!desktop::validate_webdav_url("http://[0.0.0.1::1]:8080/dav/").has_value(), "IPv4 tail before :: rejected");
        expect(!desktop::validate_webdav_url("http://dav.example.net/nexus/").has_value(), "non-loopback plaintext HTTP rejected");
        expect(!desktop::validate_webdav_url("https://user:pass@dav.example.net/").has_value(), "embedded URL credentials rejected");
        expect(!desktop::validate_webdav_url("ftp://dav.example.net/").has_value(), "non-HTTP scheme rejected");
        expect(!desktop::validate_webdav_url("https://dav.example.net/\r\nX-Inject: 1").has_value(), "CRLF injection rejected");
        // P3A-M6 + R2-LOW: Explicit & percent-encoded legacy nexus-workspace-v1.enc targets rejected fail-closed.
        expect(!desktop::validate_webdav_url("https://dav.example.net/nexus/nexus-workspace-v1.enc").has_value(),
            "explicit nexus-workspace-v1.enc URL rejected");
        expect(!desktop::validate_webdav_url("https://dav.example.net/nexus/NEXUS-WORKSPACE-V1.ENC?token=abc").has_value(),
            "explicit uppercase nexus-workspace-v1.enc with query rejected");
        expect(!desktop::validate_webdav_url("https://dav.example.net/nexus/nexus-workspace-%761.enc").has_value(),
            "percent-encoded v1.enc rejected");
        expect(!desktop::validate_webdav_url("https://dav.example.net/nexus/nexus-workspace-v1%2eenc?tok=1").has_value(),
            "percent-encoded dot v1.enc rejected");
        expect(!desktop::validate_webdav_url("https://dav.example.net/nexus%2Fnexus-workspace-v1.enc").has_value(),
            "percent-encoded slash v1.enc rejected");
        expect(!desktop::validate_webdav_url("https://dav.example.net/nexus/nexus-workspace-v1.enc/").has_value(),
            "trailing-slash v1.enc rejected");
        expect(desktop::validate_webdav_url("https://dav.example.net/nexus/nexus-workspace-v2.enc?token=abc").has_value(),
            "explicit nexus-workspace-v2.enc with query accepted");
    }

    auto test_passphrase_and_webdav_isolation_from_workspace() -> void {
        auto dir = make_temp_dir("isolation");
        auto host = desktop::make_default_desktop_host_config(dir, "/run/nexus.sock");
        host.webdav_url = "https://dav.example.net/nexus/";
        host.webdav_username = "alice";
        host.webdav_password = "super-secret-dav-password";
        host.sync_passphrase = "ultra-secret-e2ee-passphrase";
        host.sync_device_label = "Linux-Workstation";
        host.webdav_last_etag = "\"etag-42\"";
        host.webdav_last_revision = 12;

        auto host_path = dir / "host.json";
        expect(desktop::save_desktop_host_config(host_path, host), "save host.json with WebDAV creds");
#ifndef _WIN32
        struct stat st{};
        expect(::stat(host_path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "host.json written 0600");
#endif
        std::ifstream host_in(host_path, std::ios::binary);
        std::ostringstream host_ss;
        host_ss << host_in.rdbuf();
        auto reloaded = desktop::desktop_host_from_json(host_ss.str());
        expect(reloaded && reloaded->webdav_url == host.webdav_url && reloaded->webdav_password == host.webdav_password &&
               reloaded->sync_passphrase == host.sync_passphrase && reloaded->webdav_last_etag == "\"etag-42\"" &&
               reloaded->webdav_last_revision == 12, "host.json round-trips WebDAV & sync passphrase");

        auto ws = desktop::make_default_workspace();
        auto ws_json = desktop::workspace_to_json(ws);
        expect(!ws_json.contains("webdav_url") && !ws_json.contains("webdav_password") &&
               !ws_json.contains("sync_passphrase") && !ws_json.contains("super-secret-dav-password") &&
               !ws_json.contains("ultra-secret-e2ee-passphrase"),
            "workspace.json NEVER contains WebDAV credentials or E2EE sync passphrase");

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    auto test_share_sync_and_udp_probe_parsers_and_argvs() -> void {
        auto ex = desktop::parse_share_export_json(
            R"({"ok":true,"uri":"nexus://share/v1/eyJzY2hlbWFfdmVyc2lvbiI6MX0","exported_count":2,"warnings":[],"errors":[]})");
        expect(ex.ok && ex.uri.starts_with("nexus://share/v1/") && ex.exported_count == 2, "export-share JSON parsed");

        expect(desktop::parse_sync_envelope_meta(R"({"format":"nexus-sync-v1","ciphertext_b64":"AQID"})").valid,
               "recognize the core sync envelope format");
        expect(!desktop::parse_sync_envelope_meta(R"({"format":"nexus-sync-v2","ciphertext_b64":"AQID"})").valid,
               "workspace version must not be treated as the envelope version");

        auto im = desktop::parse_share_import_json(
            R"({"ok":true,"imported_ids":["p1","p2"],"warnings":["remapped"],"errors":[],"workspace_json":"{}"})");
        expect(im.ok && im.imported_ids.size() == 2 && im.workspace_json == "{}", "import-share JSON parsed");

        auto seal = desktop::parse_sync_seal_json(
            R"({"ok":true,"revision":9,"updated_at_ms":1764000001000,"envelope_sha256":"abcd","warnings":[],"errors":[],"envelope_json":"{\"format\":\"nexus-sync-v1\"}"})");
        expect(seal.ok && seal.revision == 9 && !seal.envelope_json.empty(), "seal-sync JSON parsed");

        auto open = desktop::parse_sync_open_json(
            R"({"ok":true,"revision":9,"updated_at_ms":1764000001000,"device_label":"Phone","warnings":[],"errors":[],"restored_secret_files":["/cfg/secrets/sec-abc.secret"],"workspace_json":"{\"schema_version\":2}"})");
        expect(open.ok && open.revision == 9 && open.device_label == "Phone" &&
               open.restored_secret_files.size() == 1 && open.restored_secret_files[0] == "/cfg/secrets/sec-abc.secret",
            "open-sync JSON parsed including restored_secret_files");

        auto stun = desktop::parse_udp_probe_json(
            R"({"ok":true,"kind":"stun","via_socks5":true,"rtt_ms":24,"attempts":1,"detail":"mapped 203.0.113.9:51820","error":""})");
        expect(stun.ok && stun.kind == "stun" && stun.via_socks5 && stun.rtt_ms == 24 && stun.detail.contains("203.0.113.9"),
            "udp-probe STUN JSON parsed");

        std::array<std::string, 2> ids{"p-a", "p-b"};
        auto ex_argv = desktop::build_export_share_argv("/usr/bin/nexus", "/cfg/ws.json", ids);
        expect(ex_argv.size() == 10 && ex_argv[2] == "export-share" && ex_argv.back() == "--json-result", "export-share argv");

        auto im_argv = desktop::build_import_share_argv("/usr/bin/nexus", "/cfg/ws.json", "/cfg/secrets/uri.tmp", "manual");
        expect(im_argv.size() == 10 && im_argv[2] == "import-share" && im_argv[5] == "--uri-file" && im_argv.back() == "--json-result",
            "P1 #1: import-share argv uses --uri-file (never raw secret URI on argv)");

        auto udp_argv = desktop::build_udp_probe_argv("/usr/bin/nexus", "stun", "", "127.0.0.1:7890", 3000, 2);
        expect(udp_argv.size() == 12 && udp_argv[1] == "tools" && udp_argv[2] == "udp-probe" && udp_argv.back() == "--json",
            "udp-probe argv");

        auto has_flag_pair = [](std::vector<std::string> const& argv, std::string_view flag, std::string_view val) -> bool {
            for (std::size_t i = 0; i + 1 < argv.size(); ++i) {
                if (argv[i] == flag && argv[i + 1] == val) return true;
            }
            return false;
        };
        auto has_flag = [](std::vector<std::string> const& argv, std::string_view flag) -> bool {
            return std::ranges::find(argv, flag) != argv.end();
        };

        // M-4: seal-sync & open-sync argv builders emit --secrets-dir <dir> when non-empty and omit when empty.
        auto seal_argv = desktop::build_seal_sync_argv(
            "/usr/bin/nexus", "/cfg/ws.json", "/cfg/secrets/pass.tmp", "Linux-Box", "/cfg/secrets");
        expect(seal_argv.size() == 12 && seal_argv[1] == "workspace" && seal_argv[2] == "seal-sync" &&
               has_flag_pair(seal_argv, "--workspace", "/cfg/ws.json") &&
               has_flag_pair(seal_argv, "--passphrase-file", "/cfg/secrets/pass.tmp") &&
               has_flag_pair(seal_argv, "--device-label", "Linux-Box") &&
               has_flag_pair(seal_argv, "--secrets-dir", "/cfg/secrets") &&
               seal_argv.back() == "--json-result",
            "M-4: build_seal_sync_argv emits --secrets-dir <dir>");

        auto seal_argv_no_sec = desktop::build_seal_sync_argv(
            "/usr/bin/nexus", "/cfg/ws.json", "/cfg/secrets/pass.tmp", "", {});
        expect(seal_argv_no_sec.size() == 8 && !has_flag(seal_argv_no_sec, "--secrets-dir") &&
               !has_flag(seal_argv_no_sec, "--device-label") && seal_argv_no_sec.back() == "--json-result",
            "M-4: build_seal_sync_argv omits --secrets-dir when empty");
        expect(desktop::build_seal_sync_argv({}, "/cfg/ws.json", "/cfg/secrets/pass.tmp").empty(),
            "M-4: build_seal_sync_argv rejects missing required args");

        auto open_argv = desktop::build_open_sync_argv(
            "/usr/bin/nexus", "/cfg/secrets/env.tmp", "/cfg/secrets/pass.tmp", "/cfg/secrets");
        expect(open_argv.size() == 10 && open_argv[1] == "workspace" && open_argv[2] == "open-sync" &&
               has_flag_pair(open_argv, "--envelope", "/cfg/secrets/env.tmp") &&
               has_flag_pair(open_argv, "--passphrase-file", "/cfg/secrets/pass.tmp") &&
               has_flag_pair(open_argv, "--secrets-dir", "/cfg/secrets") &&
               open_argv.back() == "--json-result",
            "M-4: build_open_sync_argv emits --secrets-dir <dir>");

        auto open_argv_no_sec = desktop::build_open_sync_argv(
            "/usr/bin/nexus", "/cfg/secrets/env.tmp", "/cfg/secrets/pass.tmp", {});
        expect(open_argv_no_sec.size() == 8 && !has_flag(open_argv_no_sec, "--secrets-dir") &&
               open_argv_no_sec.back() == "--json-result",
            "M-4: build_open_sync_argv omits --secrets-dir when empty");
        expect(desktop::build_open_sync_argv("/usr/bin/nexus", {}, "/cfg/secrets/pass.tmp").empty(),
            "M-4: build_open_sync_argv rejects missing required args");

        // Verify transient passphrase & share-URI files are cleaned up on failure
        auto dir = make_temp_dir("passwipe");
        auto sec = dir / "secrets";
        std::filesystem::create_directories(sec);
        auto bad_seal = desktop::seal_sync_via_core(dir / "missing-nexus", dir / "ws.json", "my-passphrase", "dev", sec);
        expect(!bad_seal.ok, "missing binary fails closed");
        auto bad_imp = desktop::import_share_via_core(dir / "missing-nexus", dir / "ws.json", "nexus://share/v1/abc", "manual", {}, sec);
        expect(!bad_imp.ok, "missing binary import-share fails closed");
        std::size_t leftover = 0;
        for (auto const& _ : std::filesystem::directory_iterator(sec)) ++leftover;
        expect(leftover == 0, "zero leftover transient passphrase/URI files in secrets_dir");

#ifndef _WIN32
        // M-4 end-to-end subprocess check: seal_sync_via_core & open_sync_via_core pass --secrets-dir <sec> to core binary.
        {
            auto argv_dump = dir / "argv-dump.txt";
            auto mock_core = dir / "mock-nexus.sh";
            {
                std::ofstream sh(mock_core, std::ios::binary);
                sh << "#!/bin/sh\n"
                   << ": > \"" << argv_dump.string() << "\"\n"
                   << "for a in \"$@\"; do printf '%s\\n' \"$a\" >> \"" << argv_dump.string() << "\"; done\n"
                   << "if [ \"$2\" = \"seal-sync\" ]; then\n"
                   << "  printf '%s\\n' '{\"ok\":true,\"revision\":4,\"updated_at_ms\":1764000001000,\"envelope_sha256\":\"aa\",\"warnings\":[],\"errors\":[],\"envelope_json\":\"{\\\"format\\\":\\\"nexus-sync-v1\\\"}\"}'\n"
                   << "else\n"
                   << "  printf '%s\\n' '{\"ok\":true,\"revision\":4,\"updated_at_ms\":1764000001000,\"device_label\":\"Dev\",\"warnings\":[],\"errors\":[],\"restored_secret_files\":[\"/tmp/sec-1.secret\"],\"workspace_json\":\"{\\\"schema_version\\\":2}\"}'\n"
                   << "fi\n";
            }
            expect(::chmod(mock_core.c_str(), 0700) == 0, "chmod mock-nexus.sh");
            auto read_argv_lines = [&]() -> std::vector<std::string> {
                std::ifstream in(argv_dump);
                std::vector<std::string> lines;
                std::string line;
                while (std::getline(in, line)) lines.push_back(line);
                return lines;
            };

            auto ws_file = dir / "ws.json";
            { std::ofstream(ws_file) << R"({"schema_version":2,"revision":4})"; }
            auto sres = desktop::seal_sync_via_core(mock_core, ws_file, "sync-pass", "Desk-Linux", sec);
            auto sargs = read_argv_lines();
            expect(sres.ok && sres.revision == 4 &&
                   sargs.size() >= 2 && sargs[0] == "workspace" && sargs[1] == "seal-sync" &&
                   has_flag_pair(sargs, "--secrets-dir", sec.string()) &&
                   has_flag_pair(sargs, "--device-label", "Desk-Linux") &&
                   has_flag(sargs, "--json-result"),
                "M-4: seal_sync_via_core passes --secrets-dir <sec> to core binary");

            auto ores = desktop::open_sync_via_core(mock_core, sres.envelope_json, "sync-pass", sec);
            auto oargs = read_argv_lines();
            expect(ores.ok && ores.revision == 4 && ores.restored_secret_files.size() == 1 &&
                   oargs.size() >= 2 && oargs[0] == "workspace" && oargs[1] == "open-sync" &&
                   has_flag_pair(oargs, "--secrets-dir", sec.string()) &&
                   has_flag(oargs, "--json-result"),
                "M-4: open_sync_via_core passes --secrets-dir <sec> to core binary");

            auto sres_empty = desktop::seal_sync_via_core(mock_core, ws_file, "sync-pass", "Desk-Linux", {});
            auto sargs_empty = read_argv_lines();
            expect(sres_empty.ok && !has_flag(sargs_empty, "--secrets-dir"),
                "M-4: seal_sync_via_core omits --secrets-dir when secrets_dir is empty");

            auto ores_empty = desktop::open_sync_via_core(mock_core, sres_empty.envelope_json, "sync-pass", {});
            auto oargs_empty = read_argv_lines();
            expect(ores_empty.ok && !has_flag(oargs_empty, "--secrets-dir"),
                "M-4: open_sync_via_core omits --secrets-dir when secrets_dir is empty");

            std::size_t after_mock = 0;
            for (auto const& _ : std::filesystem::directory_iterator(sec)) ++after_mock;
            expect(after_mock == 0, "M-4: zero leftover transient files in secrets_dir after seal/open");
        }
#endif

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    auto test_subscription_crud_and_latency_sync_v2() -> void {
        desktop::WorkspaceDocument doc = desktop::make_default_workspace();
        auto const base_subs = doc.subscriptions.size();
        auto bad = desktop_ui_helpers::upsert_subscription_v2(doc, "", "Bad", "node_list", "imported_graph", "file:///etc/passwd", "", "", "", "");
        expect(!bad.has_value(), "reject unsafe subscription scheme");
        auto rem = desktop_ui_helpers::upsert_subscription_v2(
            doc, "", "Provider-A", "full_config", "imported_graph", "https://sub.example.net/feed", "HK|JP", "Expire", "Nexus/2", "ob-relay");
        expect(rem.has_value() && rem->is_remote && doc.subscriptions.size() == base_subs + 1, "create v2 subscription");
        auto ren = desktop_ui_helpers::upsert_subscription_v2(
            doc, rem->id, "Provider-A-Renamed", "full_config", "raw_kdl", "https://sub.example.net/feed", "", "", "", "");
        bool renamed_ok = false;
        for (auto const& s : doc.subscriptions)
            if (s.id == rem->id && s.name == "Provider-A-Renamed" && s.full_config_mode == "raw_kdl") renamed_ok = true;
        expect(ren.has_value() && ren->updated && ren->id == rem->id && renamed_ok, "update v2 subscription in-place");

        desktop::OutboundItem n1{.id = "n-hk", .tag = desktop::make_outbound_tag("n-hk"), .name = "HK-01", .subscription_id = rem->id, .kind = "protocol"};
        n1.node = {.protocol = "vless", .server = "hk.example.net", .port = 443, .password = "11111111-1111-1111-1111-111111111111"};
        desktop::OutboundItem n2{.id = "n-eu", .tag = desktop::make_outbound_tag("n-eu"), .name = "DE-01", .subscription_id = "manual", .kind = "protocol"};
        n2.node = {.protocol = "trojan", .server = "de.example.net", .port = 443, .password = "secret"};
        doc.outbounds = {n1, n2};

        desktop::TelemetryStoreData tel{};
        desktop::TelemetryStoreData::Measurements live_ms{{n1.tag, 32}, {"DE-01", 118}};
        expect(tel.merge_latencies(doc.outbounds, live_ms), "merge live latencies by Core tag & name");
        expect(tel.entries.size() == 2, "merged telemetry contains both probed outbounds");
        auto prior = tel.entries[0].last_tested_ms;
        expect(!tel.merge_latencies(doc.outbounds, live_ms) && tel.entries[0].last_tested_ms == prior,
            "identical observations do not refresh telemetry timestamps");
        auto duplicate = doc.outbounds;
        duplicate[1].name = duplicate[0].name;
        expect(!tel.merge_latencies(duplicate, {{"HK-01", 60}}), "ignore ambiguous display names");
        expect(tel.merge_latencies(duplicate, {{n1.tag, 42}, {n2.id, 65}, {"HK-01", 60}}) &&
            tel.entries[0].delay_ms == 42 && tel.entries[1].delay_ms == 65, "tags and IDs distinguish equal names");
        duplicate[1].name = n1.tag;
        expect(tel.merge_latencies(duplicate, {{n1.tag, 44}, {n1.id, 112}}) &&
            tel.entries[0].delay_ms == 44 && tel.entries[1].delay_ms == 65,
            "a tag beats an ID and cannot be reused as another entry's display name");

        auto moved = desktop_ui_helpers::delete_subscription_safe(doc, rem->id);
        expect(moved == 1 && doc.subscriptions.size() == base_subs && doc.outbounds[0].subscription_id == "manual",
            "deleting subscription safely re-homes outbounds to manual");
    }
}

auto main() -> int {
    try {
        test_webdav_url_validation();
        test_passphrase_and_webdav_isolation_from_workspace();
        test_share_sync_and_udp_probe_parsers_and_argvs();
        test_subscription_crud_and_latency_sync_v2();
        std::println("nexus-desktop-workspace-sync-tests: ALL PASSED");
        return 0;
    } catch (std::exception const& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
