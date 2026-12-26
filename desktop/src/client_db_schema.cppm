module;
#include "sqlite3.h"

module desktop.client_db:schema;

import std;
import desktop.os;
import desktop.workspace_models;

namespace desktop::db_detail {
    inline constexpr int kClientDbSchemaVersion = 2;

    inline constexpr char const* kPragmasSql =
        "PRAGMA journal_mode = WAL;"
        "PRAGMA synchronous = NORMAL;"
        "PRAGMA foreign_keys = ON;"
        "PRAGMA busy_timeout = 5000;"
        "PRAGMA temp_store = MEMORY;"
        "PRAGMA mmap_size = 0;"
        "PRAGMA cache_size = -2000;";

    inline constexpr char const* kSchemaV2Sql = R"SQL(
CREATE TABLE IF NOT EXISTS subscriptions (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'node_list',
    full_config_mode TEXT NOT NULL DEFAULT 'imported_graph',
    default_detour_target TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    sort_order INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS outbounds (
    id TEXT PRIMARY KEY,
    tag TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'protocol',
    subscription_id TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT '',
    server TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0,
    detour_target TEXT NOT NULL DEFAULT '',
    detour_broken INTEGER NOT NULL DEFAULT 0,
    pinned INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_outbounds_sub_order ON outbounds(subscription_id, sort_order);
CREATE INDEX IF NOT EXISTS idx_outbounds_tag ON outbounds(tag);
CREATE INDEX IF NOT EXISTS idx_outbounds_protocol ON outbounds(protocol);
CREATE INDEX IF NOT EXISTS idx_outbounds_pinned ON outbounds(pinned);

CREATE TABLE IF NOT EXISTS outbound_payloads (
    outbound_id TEXT PRIMARY KEY REFERENCES outbounds(id) ON DELETE CASCADE,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS groups (
    id TEXT PRIMARY KEY,
    tag TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'selector',
    subscription_id TEXT NOT NULL DEFAULT '',
    selected_target TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_groups_sort ON groups(sort_order);

CREATE TABLE IF NOT EXISTS routing_schemes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    source_subscription_id TEXT NOT NULL DEFAULT '',
    default_target TEXT NOT NULL DEFAULT 'grp_proxy',
    sort_order INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS raw_configs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    subscription_id TEXT NOT NULL DEFAULT '',
    untrusted INTEGER NOT NULL DEFAULT 0,
    override_dns INTEGER NOT NULL DEFAULT 0,
    sort_order INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS workspace_meta (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS node_telemetry (
    outbound_id TEXT PRIMARY KEY,
    latency_ms INTEGER NOT NULL DEFAULT -1,
    ewma_ms INTEGER NOT NULL DEFAULT -1,
    status_code INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT '',
    tested_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS traffic_ledger (
    bucket_hour INTEGER NOT NULL,
    outbound_id TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL DEFAULT 0,
    download_bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket_hour, outbound_id)
);

CREATE TABLE IF NOT EXISTS host_kv (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);

PRAGMA user_version = 2;
)SQL";

    struct StmtGuard {
        sqlite3_stmt* stmt = nullptr;
        StmtGuard() = default;
        explicit StmtGuard(sqlite3_stmt* s) noexcept : stmt(s) {}
        ~StmtGuard() { if (stmt) ::sqlite3_finalize(stmt); }
        StmtGuard(StmtGuard const&) = delete;
        auto operator=(StmtGuard const&) -> StmtGuard& = delete;
        StmtGuard(StmtGuard&& o) noexcept : stmt(o.stmt) { o.stmt = nullptr; }
        auto operator=(StmtGuard&& o) noexcept -> StmtGuard& {
            if (this != &o) {
                if (stmt) ::sqlite3_finalize(stmt);
                stmt = o.stmt;
                o.stmt = nullptr;
            }
            return *this;
        }
        [[nodiscard]] auto get() const noexcept -> sqlite3_stmt* { return stmt; }
    };

    auto ensure_private_db_perms(std::filesystem::path const& db_path) noexcept -> void {
        os::ensure_private_db_perms(db_path);
    }

    auto precreate_private_file(std::filesystem::path const& db_path) noexcept -> void {
        os::precreate_private_file(db_path);
    }

    auto sqlite_err_msg(sqlite3* db, std::string_view ctx) -> std::string {
        char const* msg = db ? ::sqlite3_errmsg(db) : "null sqlite3 handle";
        return std::format("{}: {}", ctx, msg ? msg : "unknown error");
    }

    auto exec_sql(sqlite3* db, char const* sql) -> std::expected<void, std::string> {
        char* err = nullptr;
        int rc = ::sqlite3_exec(db, sql, nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            std::string msg = err ? std::string(err) : sqlite_err_msg(db, "sqlite3_exec");
            if (err) ::sqlite3_free(err);
            return std::unexpected(std::move(msg));
        }
        return {};
    }

    auto prepare_stmt(sqlite3* db, char const* sql) -> std::expected<StmtGuard, std::string> {
        sqlite3_stmt* raw = nullptr;
        int rc = ::sqlite3_prepare_v2(db, sql, -1, &raw, nullptr);
        if (rc != SQLITE_OK || !raw) {
            if (raw) ::sqlite3_finalize(raw);
            return std::unexpected(sqlite_err_msg(db, "sqlite3_prepare_v2"));
        }
        return StmtGuard{raw};
    }

    auto bind_text(sqlite3_stmt* s, int idx, std::string_view sv) noexcept -> int {
        return ::sqlite3_bind_text(s, idx, sv.data() ? sv.data() : "", static_cast<int>(sv.size()), SQLITE_TRANSIENT);
    }

    // Borrow only until the statement steps, resets or converts the column.
    auto col_text_view(sqlite3_stmt* s, int col) -> std::string_view {
        auto const* ptr = reinterpret_cast<char const*>(::sqlite3_column_text(s, col));
        int const len = ::sqlite3_column_bytes(s, col);
        if (!ptr || len <= 0) return {};
        return {ptr, static_cast<std::size_t>(len)};
    }

    auto col_text(sqlite3_stmt* s, int col) -> std::string {
        return std::string(col_text_view(s, col));
    }

    struct TxGuard {
        sqlite3* db = nullptr;
        bool active = false;
        explicit TxGuard(sqlite3* d) : db(d) {}
        auto begin() -> std::expected<void, std::string> {
            auto r = exec_sql(db, "BEGIN IMMEDIATE;");
            if (r) active = true;
            return r;
        }
        auto begin_deferred() -> std::expected<void, std::string> {
            auto r = exec_sql(db, "BEGIN DEFERRED;");
            if (r) active = true;
            return r;
        }
        auto commit() -> std::expected<void, std::string> {
            if (!active) return {};
            auto r = exec_sql(db, "COMMIT;");
            if (r) active = false;
            return r;
        }
        ~TxGuard() {
            if (active && db) (void)exec_sql(db, "ROLLBACK;");
        }
    };
    auto count_user_schema_objects(sqlite3* db) -> std::expected<std::int64_t, std::string> {
        auto st = prepare_stmt(db, "SELECT COUNT(*) FROM sqlite_master WHERE substr(name, 1, 7) != 'sqlite_';");
        if (!st) return std::unexpected(st.error());
        if (::sqlite3_step(st->get()) != SQLITE_ROW) return std::unexpected(sqlite_err_msg(db, "sqlite_master count"));
        return ::sqlite3_column_int64(st->get(), 0);
    }

    auto verify_v2_schema_tables(sqlite3* db) -> std::expected<void, std::string> {
        struct TableSpec {
            std::string_view name;
            std::span<std::string_view const> columns;
        };
        static constexpr std::array<std::string_view, 10> kSubCols{
            "id", "name", "kind", "full_config_mode", "default_detour_target",
            "url", "enabled", "sort_order", "payload_json", "updated_at",
        };
        static constexpr std::array<std::string_view, 13> kObCols{
            "id", "tag", "name", "kind", "subscription_id", "protocol", "server",
            "port", "detour_target", "detour_broken", "pinned", "sort_order", "updated_at",
        };
        static constexpr std::array<std::string_view, 2> kObPayloadCols{"outbound_id", "payload_json"};
        static constexpr std::array<std::string_view, 9> kGroupCols{
            "id", "tag", "name", "mode", "subscription_id", "selected_target",
            "sort_order", "payload_json", "updated_at",
        };
        static constexpr std::array<std::string_view, 7> kRouteCols{
            "id", "name", "source_subscription_id", "default_target", "sort_order", "payload_json", "updated_at",
        };
        static constexpr std::array<std::string_view, 8> kRawCols{
            "id", "name", "subscription_id", "untrusted", "override_dns", "sort_order", "payload_json", "updated_at",
        };
        static constexpr std::array<std::string_view, 2> kKvCols{"key", "value_json"};
        static constexpr std::array<std::string_view, 6> kTelCols{
            "outbound_id", "latency_ms", "ewma_ms", "status_code", "state", "tested_at",
        };
        static constexpr std::array<std::string_view, 4> kTrafficCols{
            "bucket_hour", "outbound_id", "upload_bytes", "download_bytes",
        };
        static constexpr std::array<TableSpec, 10> kRequiredSpecs{{
            {"subscriptions", kSubCols},
            {"outbounds", kObCols},
            {"outbound_payloads", kObPayloadCols},
            {"groups", kGroupCols},
            {"routing_schemes", kRouteCols},
            {"raw_configs", kRawCols},
            {"workspace_meta", kKvCols},
            {"node_telemetry", kTelCols},
            {"traffic_ledger", kTrafficCols},
            {"host_kv", kKvCols},
        }};
        auto st = prepare_stmt(db, "SELECT name FROM sqlite_master WHERE type = 'table';");
        if (!st) return std::unexpected(st.error());
        std::unordered_set<std::string> existing;
        int rc = SQLITE_OK;
        while ((rc = ::sqlite3_step(st->get())) == SQLITE_ROW) existing.insert(col_text(st->get(), 0));
        if (rc != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "verify_v2_schema_tables"));
        for (auto const& spec : kRequiredSpecs) {
            if (!existing.contains(std::string(spec.name))) {
                return std::unexpected(std::format("corrupt client db v2 schema: missing table '{}'", spec.name));
            }
            auto sql = std::format("PRAGMA table_info({});", spec.name);
            auto cst = prepare_stmt(db, sql.c_str());
            if (!cst) return std::unexpected(cst.error());
            std::unordered_set<std::string> cols;
            while ((rc = ::sqlite3_step(cst->get())) == SQLITE_ROW) {
                auto c = col_text(cst->get(), 1);
                for (char& ch : c) {
                    if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
                }
                cols.insert(std::move(c));
            }
            if (rc != SQLITE_DONE) return std::unexpected(sqlite_err_msg(db, "verify_v2_schema_columns"));
            for (auto const req_col : spec.columns) {
                if (!cols.contains(std::string(req_col))) {
                    return std::unexpected(
                        std::format("corrupt client db v2 schema: table '{}' missing column '{}'", spec.name, req_col));
                }
            }
        }
        return {};
    }

    auto write_workspace_meta_rows(sqlite3* db, WorkspaceDocument const& doc) -> std::expected<void, std::string>;
    auto read_workspace_meta_rows(sqlite3* db, WorkspaceDocument& doc) -> std::expected<void, std::string>;
    auto write_workspace_v2_rows(sqlite3* db, WorkspaceDocument const& doc, bool preserve_existing_pins)
        -> std::expected<void, std::string>;
}
