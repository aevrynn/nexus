#ifndef _WIN32
#include <sys/stat.h>
#endif
#include "sqlite3.h"

import std;
import desktop.client_db;
import desktop.os;
import desktop.desktop_host_config;
import desktop.telemetry_store;
import desktop.ui_prefs;
import desktop.workspace_models;
import desktop.workspace_persistence;
import desktop.workspace_store;

namespace {
    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) throw std::runtime_error(std::string(msg));
    }

    auto make_temp_dir(std::string_view suffix) -> std::filesystem::path {
        auto dir = std::filesystem::temp_directory_path() / ("nexus-client-db-test-" + std::string(suffix));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
        return dir;
    }

    auto test_schema_v2_workspace_vertical_split_and_cascade() -> void {
        auto dir = make_temp_dir("schema");
        auto db_path = dir / "nexus-client.db";
        auto db = desktop::ClientDatabase::open(db_path);
        expect(db.has_value(), "open nexus-client.db");

#ifndef _WIN32
        struct stat st{};
        expect(::stat(db_path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600,
            "nexus-client.db created with 0600 permissions on POSIX");
#endif
        auto ver = db->user_version();
        expect(ver.has_value() && *ver == 2, "PRAGMA user_version == 2");
        auto has_data0 = db->has_workspace_data();
        expect(has_data0.has_value() && !*has_data0, "fresh DB reports empty workspace");

        auto doc = desktop::make_default_workspace();
        doc.revision = 5;
        doc.updated_at_ms = 1764001234567LL;

        desktop::OutboundItem n1{
            .id = "n-hk-1", .tag = desktop::make_outbound_tag("n-hk-1"),
            .name = "HK Edge 1", .subscription_id = "sub-a", .kind = "protocol",
        };
        n1.node.protocol = "vless";
        n1.node.server = "hk1.example.net";
        n1.node.port = 443;
        n1.node.password = "uuid-hk-1";
        n1.node.tls.enabled = true;
        n1.node.tls.sni = "cdn.example.net";
        doc.outbounds.push_back(n1);

        desktop::OutboundItem n2{
            .id = "n-jp-2", .tag = desktop::make_outbound_tag("n-jp-2"),
            .name = "JP Edge 2", .subscription_id = "sub-a", .kind = "protocol",
            .detour_target = "n-hk-1",
        };
        n2.node.protocol = "trojan";
        n2.node.server = "jp2.example.net";
        n2.node.port = 8443;
        n2.node.password = "pw-jp-2";
        n2.node.extra.wg_mtu = 1312;
        n2.node.extra.wg_local_addresses = {"10.0.0.2/32", "fd00::2/128"};
        n2.node.extra.ovpn_key_direction = 0;
        n2.node.extra.oc_dtls = false;
        doc.outbounds.push_back(n2);

        desktop::OutboundItem co{
            .id = "co-1", .tag = desktop::make_outbound_tag("co-1"),
            .name = "Custom Dialer", .subscription_id = "manual", .kind = "custom_kdl",
            .custom_kdl = "outbound \"{{tag}}\" type=\"direct\" {}\n",
        };
        doc.outbounds.push_back(co);

        desktop::GroupItem g_auto{
            .id = "grp-auto", .tag = desktop::make_group_tag("grp-auto"),
            .name = "Auto Fastest", .mode = "url-test",
            .static_members = {"n-hk-1", "n-jp-2"},
            .selected_target = "n-hk-1",
        };
        doc.groups.push_back(g_auto);

        doc.subscriptions.push_back({
            .id = "sub-a", .name = "Sub A", .kind = "full_config", .full_config_mode = "imported_graph",
            .default_detour_target = "co-1", .url = "https://sub.example.net/feed", .enabled = true,
            .usage = {.upload_bytes = 512, .download_bytes = 1024, .total_bytes = 4096},
        });
        doc.dns.simple.fake_ip_enabled = true;
        doc.dns.simple.remote_detour_target = "grp-auto";
        doc.rule_sets.push_back({.tag = "geo-cn", .source_type = "local", .format = "srs", .path = "cn.srs"});
        doc.raw_configs.push_back({.id = "raw-lab", .name = "Lab KDL", .override_dns = true, .kdl = "workers 1\n"});

        auto const version = db->external_data_version();
        expect(version.has_value(), "can observe external database changes");
        expect(db->save_workspace(doc).has_value(), "save_workspace v2 succeeds");
        expect(db->external_data_version() == version, "local workspace commit leaves external version alone");
        {
            auto peer = desktop::ClientDatabase::open(db_path);
            expect(peer.has_value() && peer->set_outbound_pinned("n-jp-2", true).has_value(),
                "another connection can edit the workspace");
            auto const changed = db->external_data_version();
            expect(changed && changed != version && db->external_data_version() == changed,
                "external commit changes the version once");
            auto reloaded = db->load_outbound_payload("n-jp-2");
            expect(reloaded && *reloaded && (**reloaded).pinned, "external pin is visible on refresh");
            expect((**reloaded).node.extra == n2.node.extra, "non-default protocol settings survive SQLite storage");
        }
        expect(db->set_outbound_pinned("n-jp-2", true).has_value(), "pin n-jp-2");

        // Fast index-only outbound listing puts pinned first & filters by subscription_id and kind.
        auto all_sum = db->list_outbound_summaries();
        expect(all_sum.has_value() && all_sum->size() == 3 &&
               (*all_sum)[0].id == "n-jp-2" && (*all_sum)[0].pinned &&
               (*all_sum)[0].protocol == "trojan" && (*all_sum)[0].port == 8443 &&
               (*all_sum)[0].detour_target == "n-hk-1",
            "list_outbound_summaries reads index columns with pinned-first ordering");

        auto sub_sum = db->list_outbound_summaries("sub-a", "protocol");
        expect(sub_sum.has_value() && sub_sum->size() == 2, "list_outbound_summaries filters by subscription_id + kind");

        auto payload = db->load_outbound_payload("n-hk-1");
        expect(payload.has_value() && payload->has_value() && (**payload).node.tls.sni == "cdn.example.net",
            "load_outbound_payload reads full vertical-split JSON");
        expect((**payload).node.extra == n1.node.extra, "omitted extension fields retain all defaults");

        // Verify ON DELETE CASCADE removes matching outbound_payloads row.
        auto cnt_before = db->count_outbound_payloads();
        expect(cnt_before.has_value() && *cnt_before == 3, "3 rows in outbound_payloads before delete");
        auto del = db->delete_outbound("n-hk-1");
        expect(del.has_value() && *del, "delete_outbound removes outbound");
        auto cnt_after = db->count_outbound_payloads();
        expect(cnt_after.has_value() && *cnt_after == 2, "ON DELETE CASCADE pruned outbound_payloads row");
        auto gone = db->load_outbound_payload("n-hk-1");
        expect(gone.has_value() && !gone->has_value(), "deleted payload no longer exists");

        // Targeted 1ms hot-switch group selection persistence
        auto upd_grp = db->update_group_selected_target("grp-auto", "n-jp-2");
        expect(upd_grp.has_value() && *upd_grp, "update_group_selected_target persists selected_target");
        auto loaded_sel = db->load_workspace();
        expect(loaded_sel.has_value(), "load_workspace after update_group_selected_target");
        auto const* g_after = desktop::find_group(*loaded_sel, "grp-auto");
        expect(g_after && g_after->selected_target == "n-jp-2", "group selected_target persisted cleanly");

        // Full workspace save & reload round-trip preserves all v2 tables + pinned state.
        expect(db->save_workspace(doc).has_value(), "re-save workspace preserves pinned state");
        auto re_sum = db->list_outbound_summaries();
        expect(re_sum.has_value() && (*re_sum)[0].id == "n-jp-2" && (*re_sum)[0].pinned,
            "pinned flag survives full workspace save");

        auto loaded = db->load_workspace();
        expect(loaded.has_value(), "load_workspace succeeds");
        expect(loaded->schema_version == 2 && loaded->revision == 5 && loaded->updated_at_ms == 1764001234567LL,
            "schema_version, revision & updated_at_ms roundtrip");
        expect(loaded->outbounds.size() == 3 && loaded->groups.size() == 2 &&
               loaded->subscriptions.size() == 1 && loaded->routing_schemes.size() == 1 &&
               loaded->raw_configs.size() == 1,
            "all v2 tables roundtrip");
        expect(loaded->subscriptions[0].kind == "full_config" &&
               loaded->subscriptions[0].full_config_mode == "imported_graph" &&
               loaded->subscriptions[0].default_detour_target == "co-1",
            "v2 subscription kind/full_config_mode/default_detour_target roundtrip");
        expect(loaded->dns.simple.fake_ip_enabled && loaded->dns.simple.remote_detour_target == "grp-auto" &&
               loaded->rule_sets.size() == 1 && loaded->raw_configs[0].override_dns,
            "workspace_meta dns / rule_sets / raw_configs roundtrip");

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    auto test_telemetry_traffic_ledger_and_memory_reclaim() -> void {
        auto dir = make_temp_dir("telemetry");
        auto db = desktop::ClientDatabase::open(dir / "nexus-client.db");
        expect(db.has_value(), "open db");

        expect(db->upsert_node_telemetry({"ob-1", 38, 41, 204, "healthy", 1764000000}).has_value(), "upsert telemetry ob-1");
        expect(db->upsert_node_telemetry({"ob-2", 0, 120, 0, "timeout", 1764000010}).has_value(), "upsert telemetry ob-2");
        expect(db->upsert_node_telemetry({"ob-1", 32, 37, 204, "healthy", 1764000020}).has_value(), "update telemetry ob-1");
        auto rows = db->load_node_telemetry();
        expect(rows.has_value() && rows->size() == 2 &&
               (*rows)[0].outbound_id == "ob-1" && (*rows)[0].latency_ms == 32 && (*rows)[0].ewma_ms == 37 &&
               (*rows)[0].status_code == 204 && (*rows)[1].state == "timeout",
            "node_telemetry(outbound_id) upsert & load roundtrip");

        desktop::TelemetryStoreData tel{.schema_version = 1, .active_profile_id = "ob-1"};
        tel.entries.push_back({.profile_id = "ob-1", .delay_ms = 29, .last_tested_ms = 1764000099});
        expect(db->save_telemetry(tel).has_value(), "save_telemetry succeeds");
        auto loaded_tel = db->load_telemetry();
        expect(loaded_tel.has_value() && loaded_tel->active_profile_id == "ob-1" &&
               loaded_tel->entries.size() == 1 && loaded_tel->entries[0].delay_ms == 29,
            "load_telemetry roundtrip");
        auto rich_after = db->load_node_telemetry();
        expect(rich_after.has_value() && rich_after->size() == 1 &&
               (*rich_after)[0].ewma_ms == 37 && (*rich_after)[0].status_code == 204 &&
               (*rich_after)[0].state == "healthy",
            "save_telemetry preserves rich probe metadata");

        expect(db->record_traffic_delta(490000, "ob-1", 1024, 4096).has_value(), "record delta 1");
        expect(db->record_traffic_delta(490000, "ob-1", 512, 2048).has_value(), "accumulate same bucket+outbound");
        expect(db->record_traffic_delta(490001, "ob-1", 100, 200).has_value(), "record next hour");
        expect(db->record_traffic_delta(490000, "ob-2", 50, 75).has_value(), "record sibling outbound");

        auto ob1_rows = db->query_traffic_ledger(490000, 490001, "ob-1");
        expect(ob1_rows.has_value() && ob1_rows->size() == 2 &&
               (*ob1_rows)[0].outbound_id == "ob-1" &&
               (*ob1_rows)[0].upload_bytes == 1536 && (*ob1_rows)[0].download_bytes == 6144 &&
               (*ob1_rows)[1].upload_bytes == 100 && (*ob1_rows)[1].download_bytes == 200,
            "traffic_ledger accumulates deltas accurately per (bucket_hour, outbound_id)");

        auto all_rows = db->query_traffic_ledger(490000, 490000);
        expect(all_rows.has_value() && all_rows->size() == 2, "traffic_ledger range query returns all outbounds in bucket");

        expect(db->shrink_memory().has_value(), "shrink_memory succeeds");
        desktop::reclaim_process_memory(&*db);

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    auto test_host_kv_secret_isolation_and_guards() -> void {
        auto dir = make_temp_dir("host-kv");
        auto sec_dir = dir / "secrets";

        auto db = desktop::ClientDatabase::open(dir / "nexus-client.db");
        expect(db.has_value(), "open db for host_kv & secret isolation test");

        auto host = desktop::make_default_desktop_host_config(dir, "/run/nexus.sock");
        expect(!host.control_bearer_file.empty(), "create control credentials before storing the host");
        if (auto ok = desktop::os::secure_verify_private_dir(sec_dir, "bearer token directory"); !ok) expect(false, ok.error());
        expect(host.workers == 1, "default host workers == 1");
        host.workers = 24;
        host.workers_spec = "max-2";
        host.workers_max = 12;
        host.enable_mixed = true;
        host.mixed_listen = "127.0.0.1:7895";
        host.auto_detect_interface = false;
        host.find_process = true;
        host.webdav_url = "https://dav.example.net/nexus/";
        host.webdav_username = "alice";
        host.webdav_password = "dav-super-secret-password";
        host.sync_passphrase = "e2ee-ultra-secret-passphrase";
        host.lan_password = "lan-secret-password";
        expect(desktop::save_host_config_to_db(*db, sec_dir, host), "save_host_config_to_db succeeds");

        desktop::UiPrefs prefs{};
        prefs.sidebar_collapsed = true;
        prefs.tun_elevate_persistent = false;
        prefs.theme_preference = "obsidian";
        expect(desktop::save_ui_prefs_to_db(*db, prefs), "save_ui_prefs_to_db succeeds");

        auto prefs_out = desktop::load_ui_prefs_from_db(*db);
        expect(prefs_out.has_value() && prefs_out->sidebar_collapsed && !prefs_out->tun_elevate_persistent &&
               prefs_out->theme_preference == "obsidian",
            "ui_prefs and sidebar_collapsed round-trip through SQLite host_kv");

        // Security: WebDAV/E2EE/LAN secrets MUST NOT exist in SQLite or WAL!
        auto host_kv_raw = db->get_host_kv("desktop_host");
        expect(host_kv_raw.has_value() && host_kv_raw->has_value(), "desktop_host stored in host_kv");
        expect(!host_kv_raw->value().contains("dav-super-secret-password") &&
               !host_kv_raw->value().contains("e2ee-ultra-secret-passphrase") &&
               !host_kv_raw->value().contains("lan-secret-password"),
            "WebDAV/E2EE/LAN secrets MUST NEVER be stored in SQLite host_kv");

        auto read_raw = [](std::filesystem::path const& p) {
            std::ifstream in(p, std::ios::binary);
            std::ostringstream ss;
            if (in) ss << in.rdbuf();
            return ss.str();
        };
        auto db_bytes = read_raw(dir / "nexus-client.db") + read_raw(dir / "nexus-client.db-wal");
        expect(!db_bytes.contains("dav-super-secret-password") &&
               !db_bytes.contains("e2ee-ultra-secret-passphrase") &&
               !db_bytes.contains("lan-secret-password"),
            "raw SQLite database and WAL files contain zero WebDAV/E2EE/LAN secrets");

        auto creds_path = sec_dir / "sync-creds.json";
        expect(std::filesystem::is_regular_file(creds_path), "0600 sync-creds.json created");
#ifndef _WIN32
        struct stat st{};
        expect(::stat(creds_path.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "sync-creds.json has 0600 mode");
#endif
        auto host_reloaded = desktop::load_host_config_from_db(*db, dir, sec_dir, "/run/nexus.sock");
        expect(host_reloaded.workers == 24 && host_reloaded.workers_spec == "max-2" &&
               host_reloaded.workers_max == 12 && host_reloaded.mixed_listen == "127.0.0.1:7895" &&
               !host_reloaded.auto_detect_interface && host_reloaded.find_process &&
               host_reloaded.webdav_password == "dav-super-secret-password" &&
               host_reloaded.sync_passphrase == "e2ee-ultra-secret-passphrase" &&
               host_reloaded.lan_password == "lan-secret-password",
            "load_host_config_from_db re-hydrates non-secrets from SQLite + secrets from 0600 file");

        auto core_host_json = desktop::desktop_host_to_core_json(host_reloaded);
        expect(!core_host_json.contains("dav-super-secret-password") &&
               !core_host_json.contains("e2ee-ultra-secret-passphrase") &&
               core_host_json.contains("\"schema_version\": 2") &&
               core_host_json.contains("\"inbounds\"") &&
               core_host_json.contains("127.0.0.1:7895"),
            "desktop_host_to_core_json emits v2 canonical inbounds[] and excludes WebDAV/E2EE secrets");

        expect(!db->set_host_kv("bad_top", R"({"webdav_password":"leak"})").has_value() &&
               !db->set_host_kv("bad_nested", R"({"desktop":{"sync_passphrase":"leak"}})").has_value() &&
               !db->set_host_kv("webdav_password", R"("raw-secret")").has_value() &&
               !db->set_host_kv("SYNC_PASSPHRASE", R"("raw-secret")").has_value() &&
               !db->set_host_kv("bad_deep", R"({"a":[{"b":{"lan_password":"deep-leak"}}]})").has_value(),
            "set_host_kv refuses direct secret keys and arbitrarily nested secrets");

        // Unsupported schema guard: PRAGMA user_version != 2 (v0 with tables, v1, and > 2) fails closed on open().
        for (std::uint8_t bad_ver : {std::uint8_t{0}, std::uint8_t{1}, std::uint8_t{99}}) {
            auto fdir = make_temp_dir(std::format("bad-schema-{}", bad_ver));
            auto fdb_path = fdir / "nexus-client.db";
            {
                auto fdb = desktop::ClientDatabase::open(fdb_path);
                expect(fdb.has_value(), "create v2 db");
            }
            {
                std::fstream io(fdb_path, std::ios::in | std::ios::out | std::ios::binary);
                expect(static_cast<bool>(io), "open db file to patch SQLite user_version header");
                io.seekp(60);
                unsigned char vbytes[4] = {0, 0, 0, bad_ver};
                io.write(reinterpret_cast<char const*>(vbytes), 4);
                io.flush();
            }
            auto reopened = desktop::ClientDatabase::open(fdb_path);
            expect(!reopened.has_value(), "open() fails closed on user_version=0 with existing tables or unsupported version");
            std::error_code fec;
            std::filesystem::remove_all(fdir, fec);
        }

        // P3A-M2: user_version=2 with missing required v2 tables fails closed on open().
        {
            auto mdir = make_temp_dir("missing-v2-tables");
            auto mdb_path = mdir / "nexus-client.db";
            {
                std::array<unsigned char, 4096> page{};
                constexpr char kMagic[] = "SQLite format 3";
                std::memcpy(page.data(), kMagic, 16);
                page[16] = 0x10; page[17] = 0x00; // page size 4096
                page[18] = 1; page[19] = 1;       // file format read/write v1
                page[21] = 64; page[22] = 32; page[23] = 32; // embedded payload fractions
                page[27] = 1;                     // file change counter = 1
                page[31] = 1;                     // db size = 1 page
                page[47] = 4;                     // schema format 4
                page[59] = 1;                     // UTF-8 encoding
                page[63] = 2;                     // PRAGMA user_version = 2
                page[100] = 0x0d;                 // empty leaf table b-tree page (sqlite_master)
                page[105] = 0x10; page[106] = 0x00;
                std::ofstream out(mdb_path, std::ios::binary | std::ios::trunc);
                out.write(reinterpret_cast<char const*>(page.data()), static_cast<std::streamsize>(page.size()));
            }
            auto reopened = desktop::ClientDatabase::open(mdb_path);
            expect(!reopened.has_value() && reopened.error().contains("missing table"),
                "open() fails closed when user_version=2 DB is missing required v2 tables");
            std::error_code mec;
            std::filesystem::remove_all(mdir, mec);
        }

        // R2-M6: user_version=0 with table matching unescaped LIKE 'sqlite_%' (e.g. sqliteXlegacy) fails closed!
        {
            auto udir = make_temp_dir("sqlite-underscore");
            auto udb_path = udir / "nexus-client.db";
            sqlite3* raw = nullptr;
            expect(::sqlite3_open_v2(udb_path.string().c_str(), &raw, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK, "raw sqlite open");
            expect(::sqlite3_exec(raw, "CREATE TABLE sqliteXlegacy(id TEXT PRIMARY KEY); PRAGMA user_version = 0;", nullptr, nullptr, nullptr) == SQLITE_OK, "create sqliteXlegacy");
            ::sqlite3_close_v2(raw);
            auto reopened = desktop::ClientDatabase::open(udb_path);
            expect(!reopened.has_value() && reopened.error().contains("user_version=0"),
                "open() does not treat sqliteXlegacy as internal sqlite_ table");
            std::error_code uec;
            std::filesystem::remove_all(udir, uec);
        }

        // R2-M1: user_version=2 with all 10 tables present but missing a required column fails closed!
        {
            auto cdir = make_temp_dir("missing-v2-col");
            auto cdb_path = cdir / "nexus-client.db";
            {
                auto valid_db = desktop::ClientDatabase::open(cdb_path);
                expect(valid_db.has_value(), "seed valid v2 db");
            }
            sqlite3* raw = nullptr;
            expect(::sqlite3_open_v2(cdb_path.string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK, "open raw v2 db");
            expect(::sqlite3_exec(raw, "PRAGMA foreign_keys = OFF; DROP TABLE outbounds; CREATE TABLE outbounds(id TEXT PRIMARY KEY, tag TEXT NOT NULL);", nullptr, nullptr, nullptr) == SQLITE_OK,
                "replace outbounds with missing-column table");
            ::sqlite3_close_v2(raw);
            auto reopened = desktop::ClientDatabase::open(cdb_path);
            expect(!reopened.has_value() && reopened.error().contains("missing column"),
                "open() fails closed when a v2 table is missing required columns");
            std::error_code cec;
            std::filesystem::remove_all(cdir, cec);
        }

        // HIGH #5: Transactional persistence guards refuse mutations/pulls when DB is null or write fails.
        {
            auto pdir = make_temp_dir("persist-guard");
            auto psec = pdir / "secrets";
            auto orig_doc = desktop::make_default_workspace();
            orig_doc.revision = 4;
            auto orig_host = desktop::make_default_desktop_host_config(pdir, "/run/nexus.sock");
            orig_host.webdav_last_etag = "\"etag-old\"";
            orig_host.webdav_last_revision = 4;
            desktop::TelemetryStoreData orig_tel{.schema_version = 1, .active_profile_id = "orig"};

            auto next_doc = orig_doc;
            next_doc.revision = 9;
            next_doc.outbounds.push_back({.id = "ob-new", .tag = "ob_new", .name = "New Node", .kind = "protocol"});
            auto next_host = orig_host;
            next_host.webdav_last_etag = "\"etag-new\"";
            next_host.webdav_last_revision = 9;
            auto next_tel = orig_tel;
            next_tel.active_profile_id = "ob-new";

            std::string err;
            expect(!desktop_ui_helpers::try_commit_workspace_change(nullptr, orig_doc, next_doc, &err) &&
                   orig_doc.revision == 4 && orig_doc.outbounds.empty() && !err.empty(),
                "try_commit_workspace_change with null DB fails and preserves prior doc");
            expect(!desktop_ui_helpers::try_commit_host_change(nullptr, psec, orig_host, next_host, &err) &&
                   orig_host.webdav_last_etag == "\"etag-old\"" && orig_host.webdav_last_revision == 4,
                "try_commit_host_change with null DB fails and preserves prior host");
            expect(!desktop_ui_helpers::try_commit_pull_state(
                       nullptr, psec, orig_doc, orig_host, orig_tel, next_doc, next_host, next_tel, &err) &&
                   orig_doc.revision == 4 && orig_host.webdav_last_etag == "\"etag-old\"" &&
                   orig_host.webdav_last_revision == 4 && orig_tel.active_profile_id == "orig",
                "try_commit_pull_state with null DB fails and preserves prior doc, sync checkpoint, and telemetry");

            // Also verify rollback when host persistence fails (empty secrets_dir fails save_sync_secrets)
            auto pdb = desktop::ClientDatabase::open(pdir / "nexus-client.db");
            expect(pdb.has_value() && pdb->save_workspace(orig_doc).has_value(), "seed valid DB for rollback test");
            expect(!desktop_ui_helpers::try_commit_pull_state(
                       &*pdb, {}, orig_doc, orig_host, orig_tel, next_doc, next_host, next_tel, &err) &&
                   orig_doc.revision == 4 && orig_host.webdav_last_etag == "\"etag-old\"",
                "try_commit_pull_state fails and preserves state when host checkpoint save fails");
            auto db_after_fail = pdb->load_workspace();
            expect(db_after_fail.has_value() && db_after_fail->revision == 4,
                "DB workspace rolled back to prior revision on checkpoint failure");

            // R2-M2: Mid-transaction SQLite abort on telemetry rolls back workspace + host_kv + telemetry atomically!
            expect(desktop::save_host_config_to_db(*pdb, psec, orig_host), "seed orig host");
            expect(pdb->save_telemetry(orig_tel).has_value(), "seed orig tel");
            next_tel.entries.push_back({.profile_id = "ob-new", .delay_ms = 25, .last_tested_ms = 1234});
            {
                sqlite3* raw = nullptr;
                expect(::sqlite3_open_v2((pdir / "nexus-client.db").string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK, "open raw for trigger");
                expect(::sqlite3_exec(raw, "CREATE TRIGGER fail_tel BEFORE INSERT ON node_telemetry BEGIN SELECT RAISE(ABORT, 'injected_tel_fail'); END;", nullptr, nullptr, nullptr) == SQLITE_OK, "install fail trigger");
                ::sqlite3_close_v2(raw);
            }
            expect(!desktop_ui_helpers::try_commit_pull_state(
                       &*pdb, psec, orig_doc, orig_host, orig_tel, next_doc, next_host, next_tel, &err) &&
                   err.contains("injected_tel_fail") &&
                   orig_doc.revision == 4 && orig_host.webdav_last_etag == "\"etag-old\"" && orig_tel.active_profile_id == "orig",
                "try_commit_pull_state aborts cleanly when telemetry write fails mid-transaction");
            auto ws_rb = pdb->load_workspace();
            auto host_rb = desktop::load_host_config_from_db(*pdb, pdir, psec, "/run/nexus.sock");
            auto tel_rb = pdb->load_telemetry();
            expect(ws_rb.has_value() && ws_rb->revision == 4 && ws_rb->outbounds.empty() &&
                   host_rb.webdav_last_etag == "\"etag-old\"" && host_rb.webdav_last_revision == 4 &&
                   tel_rb.has_value() && tel_rb->active_profile_id == "orig",
                "single SQLite transaction rolled back workspace, host_kv, and telemetry atomically");
            {
                sqlite3* raw = nullptr;
                expect(::sqlite3_open_v2((pdir / "nexus-client.db").string().c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK, "open raw to drop trigger");
                expect(::sqlite3_exec(raw, "DROP TRIGGER fail_tel;", nullptr, nullptr, nullptr) == SQLITE_OK, "drop fail trigger");
                ::sqlite3_close_v2(raw);
            }

            expect(desktop_ui_helpers::try_commit_pull_state(
                       &*pdb, psec, orig_doc, orig_host, orig_tel, next_doc, next_host, next_tel, &err) &&
                   orig_doc.revision == 9 && orig_doc.outbounds.size() == 1 &&
                   orig_host.webdav_last_etag == "\"etag-new\"" && orig_host.webdav_last_revision == 9,
                "try_commit_pull_state advances doc and checkpoint when DB persistence succeeds");

            std::error_code pec;
            std::filesystem::remove_all(pdir, pec);
        }

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
}

auto main() -> int {
    try {
        test_schema_v2_workspace_vertical_split_and_cascade();
        test_telemetry_traffic_ledger_and_memory_reclaim();
        test_host_kv_secret_isolation_and_guards();
        std::println("nexus-desktop-client-db-tests: ALL PASSED");
        return 0;
    } catch (std::exception const& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
