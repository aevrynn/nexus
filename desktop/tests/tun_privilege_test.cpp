#include "sqlite3.h"

import std;
import desktop.client_db;
import desktop.desktop_host_config;
import desktop.telemetry_store;
import desktop.tun_helper_protocol;
import desktop.tun_privilege;
import desktop.ui_prefs;
import desktop.workspace_models;
import desktop.workspace_persistence;
import desktop.workspace_store;

namespace {
    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) throw std::runtime_error(std::string(msg));
    }

    auto has_shell_metachar(std::string_view s) noexcept -> bool {
        return s.find_first_of(";&|`$<>\"'") != std::string_view::npos;
    }

    auto test_parse_linux_cap_eff() -> void {
        expect(!desktop::parse_linux_cap_eff_has_net_admin(""), "empty status has no CAP_NET_ADMIN");
        expect(!desktop::parse_linux_cap_eff_has_net_admin("Name:\tnxd\nCapEff:\t0000000000000000\n"),
            "zero CapEff has no CAP_NET_ADMIN");
        expect(desktop::parse_linux_cap_eff_has_net_admin("CapPrm:\t0000000000001000\nCapEff:\t0000000000001000\n"),
            "bit 12 (0x1000) sets CAP_NET_ADMIN");
        expect(desktop::parse_linux_cap_eff_has_net_admin("CapEff:\t000001ffffffffff\n"),
            "full root bitmask includes CAP_NET_ADMIN");
        expect(!desktop::parse_linux_cap_eff_has_net_admin("CapEff:\t0000000000000400\n"),
            "bit 10 (CAP_NET_BIND_SERVICE only) does not match CAP_NET_ADMIN");
        expect(!desktop::parse_linux_cap_eff_has_net_admin("CapEff:\t0000000000001000zzz\n"),
            "malformed trailing chars rejected");
        expect(!desktop::parse_linux_cap_eff_has_net_admin("CapEff:\tnot_hex\n"),
            "non-hex CapEff rejected");
    }

    auto test_parse_getcap() -> void {
        expect(desktop::parse_getcap_has_net_admin("/usr/lib/nexus-desktop/nxd cap_net_bind_service,cap_net_admin=ep\n"),
            "modern getcap =ep format detected");
        expect(desktop::parse_getcap_has_net_admin("/usr/lib/nexus-desktop/nxd = cap_net_admin,cap_net_bind_service+ep\n"),
            "legacy getcap +ep format detected");
        expect(desktop::parse_getcap_has_net_admin("/usr/lib/nexus-desktop/nxd cap_net_admin=eip"),
            "eip flags include e and p");
        expect(!desktop::parse_getcap_has_net_admin("/usr/lib/nexus-desktop/nxd cap_net_admin=p\n"),
            "permitted-only without effective bit rejected");
        expect(!desktop::parse_getcap_has_net_admin("/usr/lib/nexus-desktop/nxd cap_net_bind_service=ep\n"),
            "unrelated capability rejected");
        expect(desktop::parse_getcap_has_net_admin("/usr/lib/nexus-desktop/nxd CAP_NET_ADMIN=EP\n"),
            "uppercase getcap output matched zero-alloc");
        expect(!desktop::parse_getcap_has_net_admin(""), "empty getcap output rejected");
    }

    auto test_match_linux_cmdline() -> void {
        using namespace std::string_view_literals;
        auto const exact = "/usr/lib/nexus-desktop/nxd\0-D\0/home/alice/.config/nexus\0run\0--config\0/home/alice/.config/nexus/config.kdl\0"sv;
        expect(desktop::match_linux_cmdline_for_core(exact, "/usr/lib/nexus-desktop/nxd", "/home/alice/.config/nexus/config.kdl"),
            "exact NUL-separated cmdline matches");
        auto const no_trailing_nul = "/usr/lib/nexus-desktop/nxd\0run\0--config\0/etc/nexus/config.kdl"sv;
        expect(desktop::match_linux_cmdline_for_core(no_trailing_nul, "/usr/lib/nexus-desktop/nxd", "/etc/nexus/config.kdl"),
            "cmdline without trailing NUL matches");
        expect(!desktop::match_linux_cmdline_for_core(exact, "/usr/bin/other", "/home/alice/.config/nexus/config.kdl"),
            "wrong binary rejected");
        expect(!desktop::match_linux_cmdline_for_core(exact, "/usr/lib/nexus-desktop/nxd", "/tmp/other.kdl"),
            "wrong config path rejected");
        auto const missing_val = "/usr/lib/nexus-desktop/nxd\0run\0--config\0"sv;
        expect(!desktop::match_linux_cmdline_for_core(missing_val, "/usr/lib/nexus-desktop/nxd", "/tmp/a.kdl"),
            "trailing --config with empty value rejected");
        auto const no_config_flag = "/usr/lib/nexus-desktop/nxd\0run\0/home/alice/.config/nexus/config.kdl\0"sv;
        expect(!desktop::match_linux_cmdline_for_core(no_config_flag, "/usr/lib/nexus-desktop/nxd", "/home/alice/.config/nexus/config.kdl"),
            "missing --config flag rejected");
        expect(!desktop::match_linux_cmdline_for_core("", "/usr/lib/nexus-desktop/nxd", "/etc/nexus/config.kdl"),
            "empty cmdline rejected");
    }

    auto test_argv_builders() -> void {
        auto grant = desktop::build_linux_setcap_grant_argv("/usr/lib/nexus-desktop/nxd", "/usr/bin/pkexec", "/usr/sbin/setcap");
        expect(grant.size() == 4, "grant argv has 4 elements");
        expect(grant[0] == "/usr/bin/pkexec" && grant[1] == "/usr/sbin/setcap" &&
               grant[2] == "cap_net_admin,cap_net_bind_service=+ep" && grant[3].ends_with("nxd"),
            "grant argv matches exact pkexec setcap command");
        for (auto const& a : grant) expect(!has_shell_metachar(a), "grant argv contains zero shell metacharacters");

        auto revoke = desktop::build_linux_setcap_revoke_argv("/usr/lib/nexus-desktop/nxd", "/usr/bin/pkexec", "/usr/sbin/setcap");
        expect(revoke.size() == 4 && revoke[0] == "/usr/bin/pkexec" && revoke[1] == "/usr/sbin/setcap" &&
               revoke[2] == "-r" && revoke[3].ends_with("nxd"),
            "revoke argv matches exact pkexec setcap -r command");
        for (auto const& a : revoke) expect(!has_shell_metachar(a), "revoke argv contains zero shell metacharacters");

        auto sess = desktop::build_linux_session_elevated_argv(
            "/usr/lib/nexus-desktop/nxd", "/home/alice/.config/nexus/config.kdl", "/home/alice/.config/nexus",
            1000u, 1000u, "/usr/bin/pkexec", "/usr/bin/setpriv");
        expect(sess.size() == 14, "session elevated argv has 14 elements with workdir");
        expect(sess[0] == "/usr/bin/pkexec" && sess[1] == "/usr/bin/setpriv", "pkexec + setpriv prefix");
        expect(sess[2] == "--reuid=1000" && sess[3] == "--regid=1000" && sess[4] == "--init-groups",
            "uid/gid drop flags exact");
        expect(sess[5] == "--inh-caps=+net_admin,+net_bind_service" &&
               sess[6] == "--ambient-caps=+net_admin,+net_bind_service" && sess[7] == "--",
            "minimal ambient/inheritable caps flags exact");
        expect(sess[8].ends_with("nxd") && sess[9] == "-D" && sess[10] == "/home/alice/.config/nexus" &&
               sess[11] == "run" && sess[12] == "--config" && sess[13] == "/home/alice/.config/nexus/config.kdl",
            "core binary and config args exact");
        for (auto const& a : sess) expect(!has_shell_metachar(a), "session argv contains zero shell metacharacters");
    }

    auto test_ui_prefs_tun_persistent_roundtrip() -> void {
        desktop::UiPrefs def{};
        expect(def.tun_elevate_persistent, "tun_elevate_persistent defaults to true");

        desktop::UiPrefs custom{};
        custom.tun_elevate_persistent = false;
        auto loaded_false = desktop::ui_prefs_from_json(desktop::ui_prefs_to_json(custom));
        expect(loaded_false && !loaded_false->tun_elevate_persistent, "roundtrip tun_elevate_persistent=false");

        custom.tun_elevate_persistent = true;
        auto loaded_true = desktop::ui_prefs_from_json(desktop::ui_prefs_to_json(custom));
        expect(loaded_true && loaded_true->tun_elevate_persistent, "roundtrip tun_elevate_persistent=true");
    }

    auto test_probe_host_binary(char const* argv0) -> void {
        auto probe = desktop::probe_tun_privilege(argv0 ? std::filesystem::path(argv0) : std::filesystem::path{});
        bool valid_status =
            probe.status == desktop::TunPrivilegeStatus::ready_root_or_admin ||
            probe.status == desktop::TunPrivilegeStatus::ready_persistent_cap ||
            probe.status == desktop::TunPrivilegeStatus::needs_elevation ||
            probe.status == desktop::TunPrivilegeStatus::unavailable;
        expect(valid_status, "probe_tun_privilege returns valid enum status");
        expect(!probe.detail.empty(), "probe_tun_privilege populates diagnostic detail");
        if (probe.status == desktop::TunPrivilegeStatus::ready_persistent_cap) {
            expect(probe.has_persistent_grant, "ready_persistent_cap implies has_persistent_grant");
        }
    }

    auto test_sha256_and_file() -> void {
        expect(desktop::sha256_bytes("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "SHA-256 empty string NIST vector");
        expect(desktop::sha256_bytes("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "SHA-256 'abc' NIST vector");
        expect(desktop::sha256_bytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
               "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            "SHA-256 448-bit multi-block NIST vector");
        expect(desktop::is_valid_sha256_hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
            "valid 64-hex digest accepted");
        expect(!desktop::is_valid_sha256_hex("248d6a61"), "short digest rejected");
        expect(!desktop::is_valid_sha256_hex("z48d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
            "non-hex digest rejected");

        auto tmp = std::filesystem::temp_directory_path() / "nexus-desktop-sha256-test.bin";
        {
            std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
            out.write("abc", 3);
        }
        auto file_digest = desktop::sha256_file(tmp);
        std::error_code ec;
        std::filesystem::remove(tmp, ec);
        expect(file_digest.has_value() && *file_digest == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "sha256_file matches NIST vector");
        expect(!desktop::sha256_file(tmp).has_value(), "sha256_file fails on missing file");
    }

    auto test_helper_protocol_and_security_builders() -> void {
        expect(desktop::parse_tun_helper_request("PING") == desktop::TunHelperCommand::ping, "PING parsed");
        expect(desktop::parse_tun_helper_request("STATUS") == desktop::TunHelperCommand::status, "STATUS parsed");
        expect(desktop::parse_tun_helper_request("START") == desktop::TunHelperCommand::start, "START parsed");
        expect(desktop::parse_tun_helper_request("STOP") == desktop::TunHelperCommand::stop, "STOP parsed");
        expect(!desktop::parse_tun_helper_request("PING\n").has_value(), "newline rejected in request");
        expect(!desktop::parse_tun_helper_request("ping").has_value(), "lowercase rejected");
        expect(!desktop::parse_tun_helper_request("START;id").has_value(), "command injection rejected");
        expect(!desktop::parse_tun_helper_request(std::string(300, 'A')).has_value(), "oversized request rejected");

        auto r_run = desktop::parse_tun_helper_reply(desktop::format_tun_helper_reply({true, true, 4242, "RUNNING"}));
        expect(r_run.ok && r_run.running && r_run.pid == 4242, "RUNNING reply roundtrip");
        auto r_stop = desktop::parse_tun_helper_reply(desktop::format_tun_helper_reply({true, false, 0, ""}));
        expect(r_stop.ok && !r_stop.running, "STOPPED reply roundtrip");
        auto r_err = desktop::parse_tun_helper_reply(desktop::format_tun_helper_reply({false, false, 0, "digest mismatch"}));
        expect(!r_err.ok && r_err.detail == "digest mismatch", "ERR reply roundtrip");
        expect(!desktop::parse_tun_helper_reply(std::string(1100, 'X')).ok, "oversized reply rejected");

        expect(desktop::validate_windows_sid("S-1-5-21-3623811015-3361044348-30300820-1013"), "valid user SID accepted");
        expect(desktop::validate_windows_sid("S-1-5-18"), "valid SYSTEM SID accepted");
        expect(!desktop::validate_windows_sid("S-1-5-21-1-2)(A;;GA;;;WD"), "SDDL injection SID rejected");
        expect(!desktop::validate_windows_sid("S-1-5-"), "trailing dash SID rejected");
        expect(!desktop::validate_windows_sid(""), "empty SID rejected");
        auto sddl = desktop::build_win_helper_pipe_sddl("S-1-5-21-100-200-300-1001");
        expect(sddl.has_value() && *sddl == "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;S-1-5-21-100-200-300-1001)",
            "exact Windows Named Pipe SDDL built");
        expect(!desktop::build_win_helper_pipe_sddl("bad;sid").has_value(), "invalid SID fails SDDL builder");

        auto plist = desktop::render_macos_tun_helper_plist("/Applications/Nexus & Co <1>.app/Contents/MacOS/nexus-tun-helper");
        expect(plist.has_value(), "macOS LaunchDaemon plist rendered");
        expect(plist->contains("<key>ExitTimeOut</key>\n    <integer>50</integer>"), "helper can outlive core cleanup");
        expect(plist->contains("<string>io.nexus.tun-helper</string>"), "plist contains default label");
        expect(plist->contains("Nexus &amp; Co &lt;1&gt;.app/Contents/MacOS/nexus-tun-helper"), "plist XML-escapes binary path");
        expect(plist->contains("<string>--daemon</string>") && plist->contains("<key>RunAtLoad</key>"),
            "plist contains daemon arg and RunAtLoad");
        expect(!desktop::render_macos_tun_helper_plist("relative/path").has_value(), "relative helper binary rejected");
        expect(!desktop::render_macos_tun_helper_plist("/bin/ok\n/bad").has_value(), "newline in helper path rejected");

        auto q = desktop::quote_posix_sh_arg("a'b $(id) `uname`; rm -rf /");
        expect(q.has_value() && *q == "'a'\\''b $(id) `uname`; rm -rf /'", "POSIX sh single-quoting neutralizes metachars");
        auto esc = desktop::escape_applescript_string("path \"quoted\" \\ end");
        expect(esc.has_value() && *esc == "path \\\"quoted\\\" \\\\ end", "AppleScript string escaping exact");
        expect(!desktop::escape_applescript_string("bad\nline").has_value(), "AppleScript newline rejected");
        std::array<std::string_view, 3> mac_argv{"/usr/local/bin/nexus-tun-helper", "--install", "--config=/tmp/a'b \"c\""};
        auto osa = desktop::build_macos_osascript_admin_script(mac_argv);
        expect(osa.has_value() && osa->starts_with("do shell script \"") && osa->ends_with("\" with administrator privileges"),
            "osascript admin command built cleanly");

        desktop::TunHelperPinnedConfig cfg{
            "/usr/local/bin/nxd",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "/Users/alice/.config/nexus/config.kdl",
            "/Users/alice/.config/nexus",
            "501",
            "/Library/Application Support/Nexus/bin/nxd",
        };
        auto ser = desktop::serialize_tun_helper_config(cfg);
        expect(ser.has_value(), "pinned config serialized");
        auto parsed = desktop::parse_tun_helper_config(*ser);
        expect(parsed.has_value() && parsed->binary == cfg.binary && parsed->sha256 == cfg.sha256 &&
               parsed->config == cfg.config && parsed->workdir == cfg.workdir && parsed->owner == cfg.owner &&
               parsed->staged_binary == cfg.staged_binary,
            "pinned config roundtrip exact including staged_binary");
        expect(desktop::kWinTunHelperStageDirSddl == "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)",
            "Windows staging directory SDDL restricts access to SYSTEM and Administrators");
        expect(!desktop::parse_tun_helper_config("binary=/a\nsha256=bad\nconfig=/c\nowner=501\n").has_value(),
            "bad sha256 rejected in config parse");
        expect(!desktop::parse_tun_helper_config(*ser + "extra=1\n").has_value(), "unknown key rejected");
        expect(!desktop::parse_tun_helper_config(*ser + "owner=0\n").has_value(), "duplicate owner key rejected");
        expect(!desktop::parse_tun_helper_config(*ser + "staged_binary=/tmp/x\n").has_value(), "duplicate staged_binary rejected");
    }

    auto test_tun_rollback_host_save_order_and_transition_guard() -> void {
        auto dir = std::filesystem::temp_directory_path() / "nexus-desktop-tun-rollback-test";
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
        auto sec_dir = dir / "secrets";
        auto cfg_path = dir / "config.kdl";
        auto db_path = dir / "nexus-client.db";

        auto db = desktop::ClientDatabase::open(db_path);
        expect(db.has_value(), "open db for F1-M2/F1-M3 tests");

        // F1-M2 (part 1): save_host_config_to_db commits SQLite BEFORE sync-creds.json; SQLite failure preserves prior inbound passwords.
        auto seeded = desktop::make_default_desktop_host_config(dir, "/run/nexus.sock");
        seeded.enable_tun = true;
        seeded.webdav_password = "orig-webdav-pw";
        seeded.lan_password = "orig-lan-pw";
        seeded.inbounds = {desktop::HostInboundConfig{
            .tag = "lan-mixed", .type = "mixed", .enabled = true, .listen = "0.0.0.0:7891",
            .allow_lan = true, .username = "lan-admin", .password = "explicit-inbound-pw"}};
        expect(desktop::save_host_config_to_db(*db, sec_dir, seeded), "seed host with explicit inbound password");

        {
            sqlite3* raw = nullptr;
            expect(::sqlite3_open_v2(db_path.string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK, "open raw db");
            expect(::sqlite3_exec(raw, "CREATE TRIGGER fail_host_upd BEFORE UPDATE ON host_kv BEGIN SELECT RAISE(ABORT, 'injected_host_fail'); END;", nullptr, nullptr, nullptr) == SQLITE_OK, "install host fail trigger");
            ::sqlite3_close_v2(raw);
        }
        auto mutated = seeded;
        mutated.enable_tun = false;
        mutated.inbounds.clear();
        mutated.webdav_password = "new-pw-should-not-write";
        expect(!desktop::save_host_config_to_db(*db, sec_dir, mutated), "save_host_config_to_db fails when SQLite host_kv fails");
        auto after_sql_fail = desktop::load_host_config_from_db(*db, dir, sec_dir, "/run/nexus.sock");
        expect(after_sql_fail.enable_tun && after_sql_fail.webdav_password == "orig-webdav-pw" &&
               after_sql_fail.inbounds.size() == 1 && after_sql_fail.inbounds[0].password == "explicit-inbound-pw",
            "SQLite host_kv failure leaves sync-creds.json and explicit inbound passwords untouched");
        {
            sqlite3* raw = nullptr;
            expect(::sqlite3_open_v2(db_path.string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK, "open raw db to drop");
            expect(::sqlite3_exec(raw, "DROP TRIGGER fail_host_upd;", nullptr, nullptr, nullptr) == SQLITE_OK, "drop host fail trigger");
            ::sqlite3_close_v2(raw);
        }

        // F1-M2 (part 2): save_sync_secrets failure rolls back SQLite desktop_host row cleanly.
        auto blocking_file = dir / "not-a-dir";
        { std::ofstream(blocking_file) << "block"; }
        auto bad_sec_host = seeded;
        bad_sec_host.enable_tun = false;
        expect(!desktop::save_host_config_to_db(*db, blocking_file, bad_sec_host), "save_host_config_to_db fails when secrets_dir is unwritable");
        auto after_sec_fail = desktop::load_host_config_from_db(*db, dir, sec_dir, "/run/nexus.sock");
        expect(after_sec_fail.enable_tun && after_sec_fail.inbounds.size() == 1 &&
               after_sec_fail.inbounds[0].password == "explicit-inbound-pw",
            "save_sync_secrets failure rolls back SQLite desktop_host to prior TUN-enabled row");

        // F1-M2 (part 3): TUN disable failure rollback restores previous host config, credentials, and runtime KDL, and surfaces recovery failures.
        std::string const prev_kdl = "inbound \"tun-in\" { type \"tun\" }\n";
        std::string const disabled_kdl = "inbound \"mixed-in\" { type \"mixed\" }\n";
        { std::ofstream(cfg_path) << disabled_kdl; }
        auto disabled_host = seeded;
        disabled_host.enable_tun = false;
        disabled_host.inbounds.clear();
        expect(desktop::save_host_config_to_db(*db, sec_dir, disabled_host), "commit disabled host before simulated restart failure");

        auto write_file = [](std::filesystem::path const& p, std::string_view txt) {
            std::ofstream out(p, std::ios::binary | std::ios::trunc);
            if (!out) return false;
            out.write(txt.data(), static_cast<std::streamsize>(txt.size()));
            return static_cast<bool>(out);
        };
        auto rb_ok = desktop_ui_helpers::rollback_tun_host_and_config(&*db, sec_dir, seeded, cfg_path, prev_kdl, write_file);
        expect(rb_ok.host_restored && rb_ok.config_restored, "TUN disable failure rollback succeeds");
        auto restored_host = desktop::load_host_config_from_db(*db, dir, sec_dir, "/run/nexus.sock");
        std::string restored_kdl;
        { std::ifstream in(cfg_path); std::ostringstream ss; ss << in.rdbuf(); restored_kdl = ss.str(); }
        expect(restored_host.enable_tun && restored_host.inbounds.size() == 1 &&
               restored_host.inbounds[0].password == "explicit-inbound-pw" && restored_kdl == prev_kdl,
            "TUN disable rollback restores previous TUN host, credentials, and KDL");

        auto rb_fail = desktop_ui_helpers::rollback_tun_host_and_config(
            nullptr, sec_dir, seeded, cfg_path, prev_kdl,
            [](std::filesystem::path const&, std::string_view) { return false; });
        expect(!rb_fail.host_restored && !rb_fail.config_restored, "failed rollback reported accurately");
        std::string err_msg = "Restart failed";
        desktop_ui_helpers::append_tun_rollback_notice(err_msg, rb_fail, true);
        expect(err_msg.contains("rollback failed"), "failed rollback is surfaced in error message");

        // F1-M3: Concurrent host/WebDAV saves and pull commits are refused while TUN transition is in flight.
        std::atomic<bool> tun_in_flight{true};
        auto ui_host = seeded;
        ui_host.enable_tun = false; // UI thread still holds old flag while worker already committed enable_tun=true!
        auto webdav_edit = ui_host;
        webdav_edit.webdav_url = "https://dav.example.net/nexus/";
        std::string busy_err;
        expect(!desktop_ui_helpers::try_commit_host_change(&*db, sec_dir, ui_host, webdav_edit, &busy_err, &tun_in_flight) &&
               busy_err.contains("TUN transition"),
            "try_commit_host_change refuses concurrent WebDAV save while TUN transition is in flight");
        auto db_during_tun = desktop::load_host_config_from_db(*db, dir, sec_dir, "/run/nexus.sock");
        expect(db_during_tun.enable_tun && db_during_tun.webdav_url.empty(),
            "SQLite TUN flag committed by worker is not overwritten by stale UI host snapshot");

        auto doc = desktop::make_default_workspace();
        auto next_doc = doc;
        next_doc.revision = 2;
        desktop::TelemetryStoreData tel{};
        expect(!desktop_ui_helpers::try_commit_pull_state(&*db, sec_dir, doc, ui_host, tel, next_doc, webdav_edit, tel, &busy_err, &tun_in_flight) &&
               busy_err.contains("TUN transition"),
            "try_commit_pull_state refuses concurrent checkpoint write while TUN transition is in flight");

        // After TUN UI callback publishes enable_tun=true and clears host_transition_busy, WebDAV save preserves enable_tun=true.
        ui_host.enable_tun = true;
        tun_in_flight.store(false, std::memory_order_release);
        auto after_tun_webdav = ui_host;
        after_tun_webdav.webdav_url = "https://dav.example.net/nexus/";
        expect(desktop_ui_helpers::try_commit_host_change(&*db, sec_dir, ui_host, after_tun_webdav, &busy_err, &tun_in_flight),
            "WebDAV host save succeeds once TUN transition finishes");
        auto db_after = desktop::load_host_config_from_db(*db, dir, sec_dir, "/run/nexus.sock");
        expect(db_after.enable_tun && db_after.webdav_url == "https://dav.example.net/nexus/",
            "post-transition WebDAV save preserves committed enable_tun=true");

        // C-M21: DeferredRecomposeState overwrites queued target on EVERY request (incl. empty target after delete).
        desktop_ui_helpers::DeferredRecomposeState deferred{};
        expect(!deferred.take().has_value(), "empty deferred recompose returns nullopt");
        deferred.schedule("ob_a", false);
        deferred.schedule("", true);
        auto req = deferred.take();
        expect(req.has_value() && req->target_id.empty() && req->reset_mode_rule,
            "C-M21: empty target after delete overwrites stale explicit target while coalescing reset_mode_rule");
        expect(!deferred.take().has_value(), "deferred recompose clears after take");
        deferred.schedule("ob_a", false);
        deferred.schedule("ob_b", false);
        auto req2 = deferred.take();
        expect(req2.has_value() && req2->target_id == "ob_b" && !req2->reset_mode_rule,
            "later explicit target overwrites earlier target");

        // C-H9: reconcile_tun_inbound preserves existing proxy entries and per-inbound credentials on 0.0.0.0.
        auto h9 = desktop::make_default_desktop_host_config(dir, "/run/nexus.sock");
        h9.inbounds = {
            desktop::HostInboundConfig{
                .tag = "lan-mixed", .type = "mixed", .enabled = true,
                .listen = "0.0.0.0:7890", .allow_lan = true, .username = "alice", .password = "s3cr3t-lan",
            },
            desktop::HostInboundConfig{
                .tag = "lan-socks", .type = "socks5", .enabled = true,
                .listen = "0.0.0.0:10808", .allow_lan = true, .username = "bob", .password = "s3cr3t-socks",
            },
        };
        desktop::reconcile_tun_inbound(h9, true);
        expect(h9.enable_tun && h9.inbounds.size() == 3 &&
               h9.inbounds[0].tag == "lan-mixed" && h9.inbounds[0].username == "alice" && h9.inbounds[0].password == "s3cr3t-lan" &&
               h9.inbounds[1].tag == "lan-socks" && h9.inbounds[1].username == "bob" && h9.inbounds[1].password == "s3cr3t-socks" &&
               h9.inbounds[2].type == "tun" && h9.inbounds[2].enabled,
            "C-H9: enabling TUN appends TUN without clearing proxy inbounds or stripping per-inbound auth");
        desktop::reconcile_tun_inbound(h9, false);
        expect(!h9.enable_tun && h9.inbounds.size() == 3 && !h9.inbounds[2].enabled &&
               h9.inbounds[0].username == "alice" && h9.inbounds[0].password == "s3cr3t-lan" &&
               h9.inbounds[1].username == "bob" && h9.inbounds[1].password == "s3cr3t-socks",
            "C-H9: disabling TUN disables ONLY TUN and keeps all proxy credentials intact");
        auto tun_only = desktop::make_default_desktop_host_config(dir, "/run/nexus.sock");
        tun_only.inbounds = {
            desktop::HostInboundConfig{.tag = "tun-in", .type = "tun", .enabled = true, .mtu = 1400, .inet4_address = "172.19.0.1/30"},
        };
        desktop::reconcile_tun_inbound(tun_only, false);
        expect(!tun_only.enable_tun && desktop::has_enabled_canonical_inbound(tun_only) &&
               tun_only.inbounds.size() == 2 && !tun_only.inbounds[0].enabled &&
               tun_only.inbounds[1].type == "mixed" && !tun_only.inbounds[1].allow_lan && tun_only.inbounds[1].enabled,
            "C-H9: disabling sole TUN adds safe loopback mixed fallback");

        // P4A-M5: ScopedBusyGuards always clears lifecycle_busy and host_transition_busy on exception unwind.
        std::atomic<bool> life_flag{true}, trans_flag{true};
        try {
            desktop_ui_helpers::ScopedBusyGuards guard(&life_flag, &trans_flag);
            throw std::runtime_error("simulated worker exception");
        } catch (std::runtime_error const&) {
        }
        expect(!life_flag.load() && !trans_flag.load(),
            "ScopedBusyGuards releases both busy flags when worker throws");

        // P4A-M6: Failed TUN disable recovery restarts previous Core after rollback, and surfaces failure when restart fails.
        desktop_ui_helpers::TunTransitionPhase stopped_phase{.host_persisted = true, .config_written = true, .core_stopped = true};
        int restart_calls = 0;
        auto rec_ok = desktop_ui_helpers::rollback_tun_on_exception(
            stopped_phase, &*db, sec_dir, seeded, cfg_path, prev_kdl, write_file,
            [&] { ++restart_calls; return true; });
        expect(rec_ok.rollback.host_restored && rec_ok.rollback.config_restored &&
               rec_ok.recovery_attempted && rec_ok.core_recovered && restart_calls == 1,
            "failed TUN disable rollback restarts previous Core once");

        auto rec_fail = desktop_ui_helpers::rollback_tun_on_exception(
            stopped_phase, &*db, sec_dir, seeded, cfg_path, prev_kdl, write_file,
            [&] { ++restart_calls; return false; });
        expect(rec_fail.recovery_attempted && !rec_fail.core_recovered && restart_calls == 2,
            "failed recovery restart reported accurately");
        std::string rec_msg = "Restart failed";
        desktop_ui_helpers::append_tun_recovery_notice(rec_msg, rec_fail, true);
        expect(rec_msg.contains("failed to restart previous service"),
            "failed recovery restart notice appended");

        // P4A-M7: save_sync_secrets checks remove(path, ec) error; clearing last credential fails closed and rolls back SQLite.
        auto m7_dir = dir / "m7-secrets-nonempty";
        std::filesystem::create_directories(m7_dir / "sync-creds.json" / "nested", ec);
        expect(!desktop::save_sync_secrets(m7_dir, desktop::SyncSecrets{}),
            "save_sync_secrets returns false when sync-creds.json removal fails");
        auto cleared_host = seeded;
        cleared_host.enable_tun = false;
        cleared_host.webdav_password.clear();
        cleared_host.sync_passphrase.clear();
        cleared_host.lan_password.clear();
        cleared_host.inbounds.clear();
        expect(!desktop::save_host_config_to_db(*db, m7_dir, cleared_host),
            "save_host_config_to_db fails and rolls back SQLite when sync-creds.json removal fails");
        auto after_m7_fail = desktop::load_host_config_from_db(*db, dir, sec_dir, "/run/nexus.sock");
        expect(after_m7_fail.enable_tun && after_m7_fail.webdav_password == "orig-webdav-pw",
            "SQLite desktop_host rolled back cleanly on failed credential removal");
        // Removing an existing file succeeds, and clearing when already absent also succeeds.
        expect(desktop::save_host_config_to_db(*db, sec_dir, cleared_host),
            "clearing last credential removes sync-creds.json cleanly");
        expect(!std::filesystem::exists(sec_dir / "sync-creds.json", ec),
            "sync-creds.json deleted when all credentials cleared");
        expect(desktop::save_sync_secrets(sec_dir, desktop::SyncSecrets{}),
            "clearing secrets when sync-creds.json is already absent succeeds");

        std::filesystem::remove_all(dir, ec);
    }
}

auto main(int argc, char** argv) -> int {
    try {
        test_parse_linux_cap_eff();
        test_parse_getcap();
        test_match_linux_cmdline();
        test_argv_builders();
        test_ui_prefs_tun_persistent_roundtrip();
        test_probe_host_binary(argc > 0 ? argv[0] : nullptr);
        test_sha256_and_file();
        test_helper_protocol_and_security_builders();
        test_tun_rollback_host_save_order_and_transition_guard();
        std::println("nexus-desktop-tun-privilege-tests: ALL PASSED");
        return 0;
    } catch (std::exception const& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
