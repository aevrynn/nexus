#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#endif

import std;
import desktop.desktop_host_config;
import desktop.share_link;
import desktop.telemetry_store;
import desktop.workspace_composer;
import desktop.workspace_models;
import desktop.workspace_store;
import desktop.workspace_sync;

#include "../src/workspace_ui_helpers.hpp"
#include "mock_webdav_server.hpp"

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

    auto make_fake_envelope(std::int64_t rev, std::string_view device) -> std::string {
        return std::format(
            R"({{"format":"nexus-sync-v1","kdf":"scrypt","kdf_n":32768,"kdf_r":8,"kdf_p":1,"aead":"xchacha20-poly1305","salt_b64":"AAAA","nonce_b64":"BBBB","revision":{},"updated_at_ms":1764000000000,"device_label":"{}","plaintext_sha256":"{}","ciphertext_b64":"Q0lQSEVSVEVYVA=="}})",
            rev, device, std::string(64, 'a'));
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

    auto test_webdav_push_conflict_412_and_pull_backup() -> void {
        MockWebDavServer srv;
        auto dir = make_temp_dir("webdav");
        auto ws_path = dir / "workspace.json";
        auto backups = dir / "backups";
        { std::ofstream(ws_path) << R"({"schema_version":2,"revision":3})"; }

        desktop::WebDavConfig cfg{srv.base_url(), "davuser", "davpass", "", 0};
        // 1. Initial push (404 -> MKCOL + PUT w/ If-None-Match: *) targets nexus-workspace-v2.enc!
        auto env_v3 = make_fake_envelope(3, "Desktop-Linux");
        auto p1 = desktop::webdav_push_envelope(cfg, env_v3, 3, false);
        expect(p1.status == desktop::WebDavSyncStatus::ok && p1.remote_etag == "\"etag-1\"" &&
               srv.saw_mkcol() && srv.last_put_path() == "/dav/nexus-workspace-v2.enc",
            "initial WebDAV push ran MKCOL and wrote nexus-workspace-v2.enc");
        cfg.last_etag = p1.remote_etag;
        cfg.last_revision = 3;

        // 2. Another device updates remote -> ETag & revision diverge -> push MUST detect conflict!
        auto env_remote_v5 = make_fake_envelope(5, "Android-Pixel");
        srv.set_remote_state("\"etag-remote-5\"", env_remote_v5);
        auto p_conflict = desktop::webdav_push_envelope(cfg, make_fake_envelope(4, "Desktop-Linux"), 4, false);
        expect(p_conflict.status == desktop::WebDavSyncStatus::conflict &&
               p_conflict.remote_etag == "\"etag-remote-5\"" &&
               p_conflict.remote_revision == 5 &&
               p_conflict.remote_device_label == "Android-Pixel",
            "ETag/revision divergence returns Conflict with remote metadata without overwriting");
        expect(srv.current_body() == env_remote_v5, "remote envelope untouched after conflict");

        // 3. Explicit force_overwrite succeeds!
        auto env_force_v6 = make_fake_envelope(6, "Desktop-Linux");
        auto p_force = desktop::webdav_push_envelope(cfg, env_force_v6, 6, true);
        expect(p_force.status == desktop::WebDavSyncStatus::ok && srv.current_body() == env_force_v6,
            "force_overwrite push succeeds");
        cfg.last_etag = p_force.remote_etag;
        cfg.last_revision = 6;

        // 4. Concurrent race: HEAD matches ETag, then PUT gets 412 Precondition Failed -> returns Conflict!
        srv.trigger_next_put_412();
        auto p_412 = desktop::webdav_push_envelope(cfg, make_fake_envelope(7, "Desktop-Linux"), 7, false);
        expect(p_412.status == desktop::WebDavSyncStatus::conflict, "HTTP 412 race returns Conflict cleanly");

        // 5. Pull conflict: BOTH higher remote rev AND equal-revision divergence (last=6, local=7, remote=7) MUST return Conflict!
        srv.set_remote_state("\"etag-remote-7\"", make_fake_envelope(7, "MacBook"));
        auto pull_eq_conflict = desktop::webdav_pull_envelope(cfg, ws_path, backups, 7, false);
        expect(pull_eq_conflict.status == desktop::WebDavSyncStatus::conflict && pull_eq_conflict.remote_revision == 7,
            "pull detects equal-revision post-sync divergence conflict");

        srv.set_remote_state("\"etag-remote-9\"", make_fake_envelope(9, "MacBook"));
        auto pull_conflict = desktop::webdav_pull_envelope(cfg, ws_path, backups, 8, false);
        expect(pull_conflict.status == desktop::WebDavSyncStatus::conflict && pull_conflict.remote_revision == 9,
            "pull detects local unsynced edit conflict");

        // 6. Pull with force_pull=true creates 0600 timestamped local backup and rotates oldest beyond max_keep=5
        auto pull_ok = desktop::webdav_pull_envelope(cfg, ws_path, backups, 8, true);
        expect(pull_ok.status == desktop::WebDavSyncStatus::ok && !pull_ok.backup_path.empty() &&
               pull_ok.remote_device_label == "MacBook" && pull_ok.remote_revision == 9,
            "forced pull creates backup and returns remote envelope");
        std::filesystem::path bp(std::u8string_view(reinterpret_cast<char8_t const*>(pull_ok.backup_path.data()), pull_ok.backup_path.size()));
        expect(std::filesystem::is_regular_file(bp), "pre-pull backup file exists on disk");
#ifndef _WIN32
        struct stat st{};
        expect(::stat(bp.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "pre-pull backup written with 0600 mode");
#endif
        for (int i = 0; i < 7; ++i) expect(!desktop::backup_workspace_file_0600(ws_path, backups, 5).empty(), "backup rotation write");
        std::size_t bcount = 0;
        for (auto const& _ : std::filesystem::directory_iterator(backups)) ++bcount;
        expect(bcount == 5, "pre-pull backups rotated to 5 newest files");

        // 7. P1 #2: Fail-closed on missing ETag, corrupt remote, and failed GET (HTTP 500 -> error, NOT conflict!)
        srv.set_remote_state("\"etag-x\"", make_fake_envelope(6, "Phone"));
        srv.set_omit_etag(true);
        auto p_no_etag = desktop::webdav_push_envelope(cfg, make_fake_envelope(7, "Desktop-Linux"), 7, false);
        expect(p_no_etag.status == desktop::WebDavSyncStatus::conflict, "missing ETag with non-empty last_etag fails closed as conflict");

        srv.set_remote_state("", "CORRUPT-NON-JSON-REMOTE");
        desktop::WebDavConfig no_etag_cfg{srv.base_url(), "davuser", "davpass", "", 6};
        auto p_corrupt = desktop::webdav_push_envelope(no_etag_cfg, make_fake_envelope(7, "Desktop-Linux"), 7, false);
        expect(p_corrupt.status == desktop::WebDavSyncStatus::conflict && srv.current_body() == "CORRUPT-NON-JSON-REMOTE",
            "corrupt remote file fails closed without overwrite");

        srv.trigger_next_get_500();
        auto p_get_err = desktop::webdav_push_envelope(cfg, make_fake_envelope(7, "Desktop-Linux"), 7, false);
        expect(p_get_err.status == desktop::WebDavSyncStatus::error && p_get_err.message.contains("500"),
            "failed GET during conflict check returns error (not bogus conflict)");
        srv.set_omit_etag(false);

        // 8. P2: Pull first-time pristine (rev=1, last=0 -> ok), first-time dirty (rev=3, last=0 -> conflict), and rollback (meta<local -> conflict)
        srv.set_remote_state("\"etag-rb-4\"", make_fake_envelope(4, "OldDevice"));
        desktop::WebDavConfig fresh_cfg{srv.base_url(), "davuser", "davpass", "", 0};
        expect(desktop::webdav_pull_envelope(fresh_cfg, ws_path, backups, 1, false).status == desktop::WebDavSyncStatus::ok,
            "pristine rev=1 workspace pulls cleanly without conflict");
        expect(desktop::webdav_pull_envelope(fresh_cfg, ws_path, backups, 3, false).status == desktop::WebDavSyncStatus::conflict,
            "unsynced first-time rev=3 workspace prompts conflict before pull overwrite");
        expect(desktop::webdav_pull_envelope(cfg, ws_path, backups, 6, false).status == desktop::WebDavSyncStatus::conflict,
            "remote rollback (meta.rev 4 < local 6) prompts conflict");

        // 9. Missing nexus-workspace-v2.enc returns not_found cleanly (never falls back to v1.enc)
        srv.erase_remote("/dav/nexus-workspace-v2.enc");
        srv.set_remote_state("\"etag-v1\"", make_fake_envelope(5, "Old-Host"), "/dav/nexus-workspace-v1.enc");
        auto pull_missing = desktop::webdav_pull_envelope(fresh_cfg, ws_path, backups, 1, false);
        expect(pull_missing.status == desktop::WebDavSyncStatus::not_found,
            "WebDAV pull strictly reads nexus-workspace-v2.enc and returns not_found on 404");

        // 10. Wrong credentials fail with HTTP 401
        desktop::WebDavConfig bad_cfg{srv.base_url(), "davuser", "wrongpass", "", 0};
        auto p_unauth = desktop::webdav_push_envelope(bad_cfg, env_v3, 3, false);
        expect(p_unauth.status == desktop::WebDavSyncStatus::error && p_unauth.message.contains("401"),
            "wrong WebDAV password returns 401 auth error");

        // 11. P3A-M6: Explicit nexus-workspace-v1.enc rejected in both push and pull.
        desktop::WebDavConfig v1_cfg{srv.base_url() + "nexus-workspace-v1.enc", "davuser", "davpass", "", 0};
        expect(desktop::webdav_push_envelope(v1_cfg, env_v3, 3, false).status == desktop::WebDavSyncStatus::error,
            "push rejects explicit nexus-workspace-v1.enc");
        expect(desktop::webdav_pull_envelope(v1_cfg, ws_path, backups, 1, false).status == desktop::WebDavSyncStatus::error,
            "pull rejects explicit nexus-workspace-v1.enc");

        // 12. P3A-M7: Query strings (e.g. signed/token URLs) are preserved on MKCOL, PUT, and GET!
        desktop::WebDavConfig query_cfg{srv.base_url() + "?token=sig123#frag", "davuser", "davpass", "", 0};
        auto pq = desktop::webdav_push_envelope(query_cfg, make_fake_envelope(10, "QueryHost"), 10, false);
        expect(pq.status == desktop::WebDavSyncStatus::ok &&
               srv.last_mkcol_path() == "/dav/?token=sig123" &&
               srv.last_put_path() == "/dav/nexus-workspace-v2.enc?token=sig123",
            "directory WebDAV URL preserves ?query string across MKCOL and PUT");
        auto gq = desktop::webdav_pull_envelope(query_cfg, ws_path, backups, 1, false);
        expect(gq.status == desktop::WebDavSyncStatus::ok && gq.remote_revision == 10,
            "directory WebDAV URL preserves ?query string on GET pull");

        desktop::WebDavConfig enc_query_cfg{srv.base_url() + "custom.enc?sig=abc", "davuser", "davpass", "", 0};
        auto peq = desktop::webdav_push_envelope(enc_query_cfg, make_fake_envelope(11, "EncQuery"), 11, false);
        expect(peq.status == desktop::WebDavSyncStatus::ok &&
               srv.last_put_path() == "/dav/custom.enc?sig=abc",
            "explicit .enc WebDAV URL preserves ?query string on PUT");

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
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

            auto ores = desktop::open_sync_via_core(mock_core, make_fake_envelope(4, "Desk-Linux"), "sync-pass", sec);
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

            auto ores_empty = desktop::open_sync_via_core(mock_core, make_fake_envelope(4, "Desk-Linux"), "sync-pass", {});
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
        auto bad = desktop_ui_helpers::upsert_subscription_v2(doc, "", "Bad", "node_list", "imported_graph", "file:///etc/passwd", 0, "", "", "", "");
        expect(!bad.has_value(), "reject unsafe subscription scheme");
        auto rem = desktop_ui_helpers::upsert_subscription_v2(
            doc, "", "Provider-A", "full_config", "imported_graph", "https://sub.example.net/feed", 60, "HK|JP", "Expire", "Nexus/2", "ob-relay");
        expect(rem.has_value() && rem->is_remote && doc.subscriptions.size() == base_subs + 1, "create v2 subscription");
        auto ren = desktop_ui_helpers::upsert_subscription_v2(
            doc, rem->id, "Provider-A-Renamed", "full_config", "raw_kdl", "https://sub.example.net/feed", 30, "", "", "", "");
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
        test_webdav_push_conflict_412_and_pull_backup();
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
