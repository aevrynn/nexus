#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

import std;
import desktop.client_db;
import desktop.desktop_host_config;
import desktop.mini_json;
import desktop.paths;
import desktop.share_link;
import desktop.telemetry_store;
import desktop.tun_helper_protocol;
import desktop.workspace_composer;
import desktop.workspace_models;
import desktop.workspace_store;

#include "../src/workspace_ui_helpers.hpp"
#include "../src/workspace_persist_guard.hpp"
#include "../src/workspace_staging_guards.hpp"

namespace {
    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) throw std::runtime_error(std::string(msg));
    }

    auto make_temp_dir(std::string_view suffix) -> std::filesystem::path {
        auto dir = std::filesystem::temp_directory_path() / ("nexus-r3c2-staging-" + std::string(suffix));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
        return dir;
    }

    auto read_all_text(std::filesystem::path const& p) -> std::string {
        std::ifstream in(p, std::ios::binary);
        std::ostringstream ss;
        if (in) ss << in.rdbuf();
        return ss.str();
    }

    auto escape_kdl_path(std::filesystem::path const& p) -> std::string {
        auto u8 = p.u8string();
        std::string s(reinterpret_cast<char const*>(u8.data()), u8.size());
        std::string out;
        for (char ch : s) {
            if (ch == '\\' || ch == '"') out.push_back('\\');
            out.push_back(ch);
        }
        return out;
    }

    auto make_kdl_outbound(std::string id, std::filesystem::path const& ca_path) -> desktop::OutboundItem {
        desktop::OutboundItem ob{};
        ob.id = id;
        ob.tag = desktop::make_outbound_tag(id);
        ob.name = "Fallback-" + id;
        ob.kind = "custom_kdl";
        ob.custom_kdl = "endpoint \"" + ob.tag + "\" type=\"openvpn-client\" { tls { ca-file \"" +
                        escape_kdl_path(ca_path) + "\" } }\n";
        return ob;
    }

    // M-7(a): Ownership transfers immediately at DB commit; no armed rollback guard survives commit.
    auto test_post_commit_ownership_transfer_and_exception_safety() -> void {
        auto dir = make_temp_dir("commit-transfer");
        auto secrets_root = dir / "secrets";
        auto db = desktop::ClientDatabase::open(dir / "nexus-client.db");
        expect(db.has_value(), "open sqlite db");
        auto doc = desktop::make_default_workspace();
        expect(db->save_workspace(doc).has_value(), "seed initial workspace");

        auto staged_exp = desktop::create_unique_private_subdir(secrets_root, "ovpn");
        expect(staged_exp.has_value(), "create staging dir");
        auto const staged_path = *staged_exp;
        auto const used_file = staged_path / "fallback-ca.secret";
        auto const unused_file = staged_path / "unused-dup.secret";
        expect(desktop::write_private_file_exclusive(used_file, "COMMITTED-CA-PEM"), "stage used secret");
        expect(desktop::write_private_file_exclusive(unused_file, "UNUSED-DUP-PEM"), "stage unused secret");

        bool threw_after_commit = false;
        bool retained = false;
        try {
            desktop_ui_helpers::ScopedPrivateDir guard(staged_path);
            auto next = doc;
            next.outbounds.push_back({.id = "ob-proto", .tag = "ob_proto", .name = "Proto", .kind = "protocol"});
            next.outbounds.push_back(make_kdl_outbound("ob-fb", used_file));
            ++next.revision;
            bool ok = desktop_ui_helpers::commit_ovpn_staging_transfer(
                guard, 2, doc,
                [&] { return desktop_ui_helpers::try_commit_workspace_change(&*db, doc, std::move(next)); },
                &retained);
            expect(ok && retained, "M-7: DB commit succeeds and retains referenced staging dir");
            expect(guard.committed && guard.path.empty(),
                "M-7: rollback guard is immediately disarmed and empty after DB commit");
            // Simulate an exception thrown AFTER DB commit while guard is still alive in scope.
            throw std::runtime_error("simulated post-commit UI failure");
        } catch (std::runtime_error const&) {
            threw_after_commit = true;
        }
        std::error_code ec;
        expect(threw_after_commit, "post-commit exception path executed");
        expect(std::filesystem::exists(used_file, ec) && read_all_text(used_file) == "COMMITTED-CA-PEM",
            "M-7: committed credential survives post-commit exception and guard destruction intact");
        expect(!std::filesystem::exists(unused_file, ec),
            "M-7: proven unreferenced sibling pruned on complete scan");

        // Failed DB commit MUST keep guard rollback semantics and delete uncommitted staging dir.
        auto fail_staged_exp = desktop::create_unique_private_subdir(secrets_root, "ovpn");
        expect(fail_staged_exp.has_value(), "create staging dir for failed commit");
        auto const fail_path = *fail_staged_exp;
        expect(desktop::write_private_file_exclusive(fail_path / "uncommitted.secret", "TEMP"), "stage uncommitted");
        {
            desktop_ui_helpers::ScopedPrivateDir guard(fail_path);
            bool fail_retained = true;
            bool ok = desktop_ui_helpers::commit_ovpn_staging_transfer(
                guard, 1, doc,
                [&] { return desktop_ui_helpers::try_commit_workspace_change(nullptr, doc, doc); },
                &fail_retained);
            expect(!ok && !fail_retained, "M-7: failed DB commit returns false");
        }
        expect(!std::filesystem::exists(fail_path, ec),
            "M-7: uncommitted staging dir cleaned up when DB commit fails");

        std::filesystem::remove_all(dir, ec);
    }

    // M-7(b)&(c): Non-throwing scan, unreadable dir / unreadable subdir abort cleanup without deleting anything.
    auto test_scan_failure_aborts_cleanup_without_deleting() -> void {
        auto dir = make_temp_dir("scan-errors");
        auto secrets_root = dir / "secrets";
        std::error_code ec;

#ifndef _WIN32
        if (::geteuid() != 0) {
            // 1. Unreadable staging root (chmod 0000): scan returns error, NEVER throws, NEVER deletes.
            {
                auto sub = desktop::create_unique_private_subdir(secrets_root, "ovpn");
                expect(sub.has_value(), "create unreadable root staging dir");
                auto const staged_path = *sub;
                auto const ca_file = staged_path / "ca.secret";
                expect(desktop::write_private_file_exclusive(ca_file, "SECRET-ROOT-UNREADABLE"), "stage ca");
                std::vector<desktop::OutboundItem> committed{make_kdl_outbound("ob-unr", ca_file)};

                expect(::chmod(staged_path.c_str(), 0000) == 0, "chmod 0000 staging root");
                auto const scan = desktop_ui_helpers::scan_staging_dir_nonthrowing(staged_path);
                expect(scan.status == desktop_ui_helpers::StagingScanStatus::error,
                    "M-7: unreadable staging root reports StagingScanStatus::error (never complete/empty)");

                {
                    desktop_ui_helpers::ScopedPrivateDir guard(staged_path);
                    bool const retained = desktop_ui_helpers::finalize_ovpn_staging_dir(guard, committed);
                    expect(retained && guard.committed && guard.path.empty(),
                        "M-7: unreadable staging root aborts cleanup and disarms rollback guard without throwing");
                }
                expect(::chmod(staged_path.c_str(), 0700) == 0, "restore staging root perms");
                expect(std::filesystem::exists(ca_file, ec) && read_all_text(ca_file) == "SECRET-ROOT-UNREADABLE",
                    "M-7: credential inside temporarily unreadable staging root survives completely intact");
            }

            // 2. Unreadable nested subdirectory (chmod 0000): previously ++it threw or saw 0 refs and wiped dir!
            {
                auto sub = desktop::create_unique_private_subdir(secrets_root, "ovpn");
                expect(sub.has_value(), "create nested unreadable staging dir");
                auto const staged_path = *sub;
                auto const nested = staged_path / "nested";
                std::filesystem::create_directories(nested, ec);
                auto const top_unused = staged_path / "top-sibling.secret";
                auto const nested_ca = nested / "ca.secret";
                expect(desktop::write_private_file_exclusive(top_unused, "TOP-SIBLING"), "stage top sibling");
                expect(desktop::write_private_file_exclusive(nested_ca, "NESTED-CA-PEM"), "stage nested ca");

                // Test BOTH referencing nested_ca AND referencing only an external path while nested is unreadable.
                std::vector<desktop::OutboundItem> committed_nested{make_kdl_outbound("ob-nest", nested_ca)};
                std::vector<desktop::OutboundItem> committed_ext{
                    make_kdl_outbound("ob-ext", "/etc/ssl/certs/ca-certificates.crt")};

                expect(::chmod(nested.c_str(), 0000) == 0, "chmod 0000 nested subdir");
                auto const scan = desktop_ui_helpers::scan_staging_dir_nonthrowing(staged_path);
                expect(scan.status == desktop_ui_helpers::StagingScanStatus::error,
                    "M-7: unreadable nested subdir reports StagingScanStatus::error without throwing");

                {
                    desktop_ui_helpers::ScopedPrivateDir guard1(staged_path);
                    expect(desktop_ui_helpers::finalize_ovpn_staging_dir(guard1, committed_nested) && guard1.committed,
                        "M-7: nested scan error retains staging dir when referenced file is inside unreadable subdir");
                    desktop_ui_helpers::ScopedPrivateDir guard2(staged_path);
                    expect(desktop_ui_helpers::finalize_ovpn_staging_dir(guard2, committed_ext) && guard2.committed,
                        "M-7: nested scan error aborts cleanup without treating incomplete scan as zero references");
                }
                expect(::chmod(nested.c_str(), 0700) == 0, "restore nested subdir perms");
                expect(std::filesystem::exists(top_unused, ec) && read_all_text(top_unused) == "TOP-SIBLING" &&
                       std::filesystem::exists(nested_ca, ec) && read_all_text(nested_ca) == "NESTED-CA-PEM",
                    "M-7: incomplete scan deletes ZERO files (both top-level and nested files preserved)");
            }

            // 3. Unreadable candidate directory causes indeterminate comparison -> aborts cleanup without deleting.
            {
                auto sub = desktop::create_unique_private_subdir(secrets_root, "ovpn");
                expect(sub.has_value(), "create staging dir for indeterminate compare");
                auto const staged_path = *sub;
                auto const staged_file = staged_path / "ca.secret";
                expect(desktop::write_private_file_exclusive(staged_file, "INDET-CA"), "stage file");

                auto const locked_dir = dir / "locked-cand";
                std::filesystem::create_directories(locked_dir, ec);
                auto const locked_cand = locked_dir / "ref.secret";
                expect(desktop::write_private_file_exclusive(locked_cand, "LOCKED"), "create locked cand");
                expect(::chmod(locked_dir.c_str(), 0000) == 0, "chmod 0000 locked_dir");

                auto const cmp = desktop_ui_helpers::compare_staged_file_path(staged_file, locked_cand);
                expect(cmp == desktop_ui_helpers::PathCompareResult::indeterminate,
                    "M-7: EACCES while resolving candidate path yields PathCompareResult::indeterminate");
                std::vector<desktop::OutboundItem> committed{make_kdl_outbound("ob-indet", locked_cand)};
                {
                    desktop_ui_helpers::ScopedPrivateDir guard(staged_path);
                    expect(desktop_ui_helpers::finalize_ovpn_staging_dir(guard, committed) && guard.committed,
                        "M-7: indeterminate path compare aborts cleanup and retains staging dir");
                }
                expect(::chmod(locked_dir.c_str(), 0700) == 0, "restore locked_dir perms");
                expect(std::filesystem::exists(staged_file, ec) && read_all_text(staged_file) == "INDET-CA",
                    "M-7: staged file preserved when path comparison fails with EACCES");
            }
        }

        // 4. Unexpected symlink inside staging dir -> scan fails safe and aborts cleanup.
        {
            auto sub = desktop::create_unique_private_subdir(secrets_root, "ovpn");
            expect(sub.has_value(), "create staging dir with symlink");
            auto const staged_path = *sub;
            auto const real_file = staged_path / "ca.secret";
            expect(desktop::write_private_file_exclusive(real_file, "REAL-CA"), "stage real file");
            std::filesystem::create_symlink(real_file, staged_path / "link.secret", ec);
            expect(!ec, "create symlink inside staging dir");
            auto const scan = desktop_ui_helpers::scan_staging_dir_nonthrowing(staged_path);
            expect(scan.status == desktop_ui_helpers::StagingScanStatus::error,
                "M-7: unexpected symlink inside staging dir yields scan error");
            std::vector<desktop::OutboundItem> committed{
                make_kdl_outbound("ob-ext", "/etc/ssl/certs/ca-certificates.crt")};
            desktop_ui_helpers::ScopedPrivateDir guard(staged_path);
            expect(desktop_ui_helpers::finalize_ovpn_staging_dir(guard, committed) && guard.committed &&
                   std::filesystem::exists(real_file, ec),
                "M-7: symlink scan anomaly aborts pruning without deleting files");
        }
#endif

        // 5. Malformed unclosed KDL string literal -> fail safe, retain staging dir without deleting.
        {
            auto sub = desktop::create_unique_private_subdir(secrets_root, "ovpn");
            expect(sub.has_value(), "create staging dir for malformed KDL");
            auto const staged_path = *sub;
            auto const ca_file = staged_path / "ca.secret";
            expect(desktop::write_private_file_exclusive(ca_file, "MALFORMED-KDL-CA"), "stage file");

            bool parse_ok = true;
            (void)desktop_ui_helpers::extract_kdl_quoted_strings("endpoint \"ob\" { tls { ca-file \"/unclosed", &parse_ok);
            expect(!parse_ok, "M-7: unclosed KDL string reports parse_ok == false");

            desktop::OutboundItem bad_kdl{};
            bad_kdl.id = "ob-bad";
            bad_kdl.tag = "ob_bad";
            bad_kdl.kind = "custom_kdl";
            bad_kdl.custom_kdl = "endpoint \"ob_bad\" { tls { ca-file \"/unclosed";
            std::vector<desktop::OutboundItem> committed{bad_kdl};
            desktop_ui_helpers::ScopedPrivateDir guard(staged_path);
            expect(desktop_ui_helpers::finalize_ovpn_staging_dir(guard, committed) && guard.committed &&
                   std::filesystem::exists(ca_file, ec),
                "M-7: malformed KDL string aborts pruning and retains staged file");
        }

        // 6. Complete, error-free scan with nested referenced file prunes only unreferenced siblings & empty subdirs.
        {
            auto sub = desktop::create_unique_private_subdir(secrets_root, "ovpn");
            expect(sub.has_value(), "create nested complete scan staging dir");
            auto const staged_path = *sub;
            auto const keep_dir = staged_path / "keep";
            auto const drop_dir = staged_path / "drop";
            std::filesystem::create_directories(keep_dir, ec);
            std::filesystem::create_directories(drop_dir, ec);
            auto const keep_file = keep_dir / "ca.secret";
            auto const drop_file = drop_dir / "unused.secret";
            expect(desktop::write_private_file_exclusive(keep_file, "KEEP-NESTED"), "stage keep nested");
            expect(desktop::write_private_file_exclusive(drop_file, "DROP-NESTED"), "stage drop nested");

            std::vector<desktop::OutboundItem> committed{make_kdl_outbound("ob-keep", keep_file)};
            desktop_ui_helpers::ScopedPrivateDir guard(staged_path);
            expect(desktop_ui_helpers::finalize_ovpn_staging_dir(guard, committed) && guard.committed &&
                   std::filesystem::exists(keep_file, ec) && !std::filesystem::exists(drop_file, ec) &&
                   !std::filesystem::exists(drop_dir, ec),
                "M-7: complete scan retains nested referenced file and prunes unreferenced sibling + empty subdir");
        }

        // 7. Missing staging directory is handled non-throwing and returns false cleanly.
        {
            auto const missing = secrets_root / "does-not-exist";
            auto const scan = desktop_ui_helpers::scan_staging_dir_nonthrowing(missing);
            expect(scan.status == desktop_ui_helpers::StagingScanStatus::missing,
                "M-7: non-existent dir returns StagingScanStatus::missing");
            std::vector<desktop::OutboundItem> committed{
                make_kdl_outbound("ob-miss", "/etc/ssl/certs/ca-certificates.crt")};
            expect(!desktop_ui_helpers::prune_committed_ovpn_staging_dir(missing, committed),
                "M-7: pruning non-existent dir returns false without throwing");
        }

        std::filesystem::remove_all(dir, ec);
    }

    auto test_elevated_kdl_secret_path_rewriting() -> void {
        auto dir = make_temp_dir("elevated-kdl-secrets");
        auto secrets = dir / "secrets";
        auto sub = secrets / "ovpn-1";
        auto outside = dir / "outside.secret";
        std::error_code ec;
        std::filesystem::create_directories(sub, ec);
        auto tok = secrets / "control-http.token";
        auto key = sub / "tls.key";
        expect(desktop::write_private_file_exclusive(tok, "BEARER-123"), "create bearer token");
        expect(desktop::write_private_file_exclusive(key, "KEY-456"), "create nested secret");
        expect(desktop::write_private_file_exclusive(outside, "OUTSIDE"), "create outside file");

        std::string const kdl =
            "// comment \"" + escape_kdl_path(tok) + "\"\n"
            "/* block \"" + escape_kdl_path(key) + "\" */\n"
            "control-api {\n"
            "  bearer-token-file \"" + escape_kdl_path(tok) + "\"\n"
            "}\n"
            "outbound \"a\" { password-file \"" + escape_kdl_path(tok) + "\" key-file \"" + escape_kdl_path(key) + "\" }\n"
            "outbound \"b\" { ca-file \"" + escape_kdl_path(outside) + "\" }\n";

        std::vector<std::filesystem::path> staged_srcs;
        auto res = desktop::rewrite_kdl_secret_paths(kdl, secrets,
            [&](std::filesystem::path const& src, std::size_t idx) -> std::expected<std::string, std::string> {
                staged_srcs.push_back(src);
                return std::format("/root-rt/secret-{}.dat", idx);
            });
        expect(res.has_value(), "rewrite_kdl_secret_paths succeeds");
        expect(res->staged_files == 2 && staged_srcs.size() == 2, "deduplicates repeated secret path and stages only 2 unique files");
        expect(res->rewritten_kdl.contains("bearer-token-file \"/root-rt/secret-0.dat\""), "bearer path rewritten");
        expect(res->rewritten_kdl.contains("password-file \"/root-rt/secret-0.dat\""), "duplicate secret reuses staged-0");
        expect(res->rewritten_kdl.contains("key-file \"/root-rt/secret-1.dat\""), "nested secret rewritten");
        expect(res->rewritten_kdl.contains("ca-file \"" + escape_kdl_path(outside) + "\""), "outside file left untouched");
        expect(res->rewritten_kdl.contains("// comment \"" + escape_kdl_path(tok) + "\""), "line comment left untouched");

#ifndef _WIN32
        auto link_path = secrets / "evil-link.secret";
        std::filesystem::create_symlink(outside, link_path, ec);
        expect(!ec, "create symlink inside secrets dir");
        std::string const evil_kdl = "outbound \"x\" { key-file \"" + escape_kdl_path(link_path) + "\" }\n";
        auto bad = desktop::rewrite_kdl_secret_paths(evil_kdl, secrets,
            [](std::filesystem::path const&, std::size_t) -> std::expected<std::string, std::string> { return "/bad"; });
        expect(!bad.has_value(), "symlink inside secrets dir must be rejected");
#endif

        auto bad_unclosed = desktop::rewrite_kdl_secret_paths("outbound \"unterminated", secrets,
            [](std::filesystem::path const&, std::size_t) -> std::expected<std::string, std::string> { return "/bad"; });
        expect(!bad_unclosed.has_value(), "unterminated string literal must be rejected");

        auto bad_raw = desktop::rewrite_kdl_secret_paths("outbound \"a\" { password-file #\"/etc/shadow\"# }\n", secrets,
            [](std::filesystem::path const&, std::size_t) -> std::expected<std::string, std::string> { return "/bad"; });
        expect(!bad_raw.has_value(), "raw KDL strings must be rejected in elevated TUN config");

        auto bad_esc = desktop::rewrite_kdl_secret_paths("outbound \"a\" { password-file \"\\u{2f}etc/shadow\" }\n", secrets,
            [](std::filesystem::path const&, std::size_t) -> std::expected<std::string, std::string> { return "/bad"; });
        expect(!bad_esc.has_value(), "unicode escape sequences must be rejected in elevated TUN config");

        auto bad_svc = desktop::rewrite_kdl_secret_paths("services { acme \"a\" { state-dir \"/tmp/pwn\" } }\n", secrets,
            [](std::filesystem::path const&, std::size_t) -> std::expected<std::string, std::string> { return "/bad"; });
        expect(!bad_svc.has_value(), "privileged services block must be rejected in elevated TUN config");

        auto bad_log = desktop::rewrite_kdl_secret_paths("log { sink \"file\" path=\"/etc/cron.d/pwn\" }\n", secrets,
            [](std::filesystem::path const&, std::size_t) -> std::expected<std::string, std::string> { return "/bad"; }, dir);
        expect(!bad_log.has_value(), "log file outside workdir must be rejected in elevated TUN config");

        auto bad_secret_outside = desktop::rewrite_kdl_secret_paths("outbound \"a\" { key-file \"/etc/shadow\" }\n", secrets,
            [](std::filesystem::path const&, std::size_t) -> std::expected<std::string, std::string> { return "/bad"; }, dir);
        expect(!bad_secret_outside.has_value(), "secret directive outside secrets_dir must be rejected");

        auto ok_ws_path = desktop::rewrite_kdl_secret_paths("outbound \"a\" { transport \"ws\" { path \"/ws\" } }\n", secrets,
            [](std::filesystem::path const&, std::size_t) -> std::expected<std::string, std::string> { return "/bad"; }, dir);
        expect(ok_ws_path.has_value(), "HTTP/WS transport path '/ws' must still be permitted");

        std::filesystem::remove_all(dir, ec);
    }
}

auto main() -> int {
    try {
        test_post_commit_ownership_transfer_and_exception_safety();
        test_scan_failure_aborts_cleanup_without_deleting();
        test_elevated_kdl_secret_path_rewriting();
        std::println("nexus-desktop-r3-c2-staging-tests: ALL PASSED");
        return 0;
    } catch (std::exception const& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
