export module desktop.client_db;

import std;
import desktop.desktop_host_config;
import desktop.telemetry_store;
import desktop.ui_prefs;
import desktop.workspace_models;

export namespace desktop {
    struct OutboundSummary {
        std::string id;
        std::string tag;
        std::string name;
        std::string kind;
        std::string subscription_id;
        std::string protocol;
        std::string server;
        std::int64_t port = 0;
        std::string detour_target;
        bool detour_broken = false;
        bool pinned = false;
        std::int64_t sort_order = 0;
        std::int64_t updated_at = 0;
    };

    struct NodeTelemetryRow {
        std::string outbound_id;
        std::int64_t latency_ms = -1;
        std::int64_t ewma_ms = -1;
        std::int64_t status_code = 0;
        std::string state;
        std::int64_t tested_at = 0;
    };

    struct TrafficLedgerRow {
        std::int64_t bucket_hour = 0;
        std::string outbound_id;
        std::int64_t upload_bytes = 0;
        std::int64_t download_bytes = 0;
    };

    // Unified cross-platform SQLite 3 (WAL) Client Database (Schema v2, nexus-client.db).
    // Directly initializes fresh v2 schema (`user_version = 2`) and fails closed on unsupported versions.
    class ClientDatabase {
        std::filesystem::path db_path_;
        void* db_ = nullptr;
        std::unique_ptr<std::mutex> mu_;
        // A failed read must not let the UI replace the database with a fallback document.
        bool workspace_read_failed_ = false;

        ClientDatabase(std::filesystem::path db_path, void* db, std::unique_ptr<std::mutex> mu) noexcept;

    public:
        ~ClientDatabase();
        ClientDatabase(ClientDatabase const&) = delete;
        auto operator=(ClientDatabase const&) -> ClientDatabase& = delete;
        ClientDatabase(ClientDatabase&&) noexcept;
        auto operator=(ClientDatabase&&) noexcept -> ClientDatabase&;

        [[nodiscard]] static auto open(std::filesystem::path const& db_path)
            -> std::expected<ClientDatabase, std::string>;

        [[nodiscard]] auto path(this ClientDatabase const& self) noexcept -> std::filesystem::path const&;
        [[nodiscard]] auto user_version(this ClientDatabase& self) -> std::expected<int, std::string>;
        // Comparable only on this connection. Local writes do not advance PRAGMA data_version.
        [[nodiscard]] auto external_data_version(this ClientDatabase& self) -> std::optional<std::int64_t>;
        [[nodiscard]] auto has_workspace_data(this ClientDatabase& self) -> std::expected<bool, std::string>;
        [[nodiscard]] auto has_telemetry_data(this ClientDatabase& self) -> std::expected<bool, std::string>;

        // Workspace v2 persistence (transactional, vertical split across outbounds + outbound_payloads).
        [[nodiscard]] auto load_workspace(this ClientDatabase& self)
            -> std::expected<WorkspaceDocument, std::string>;
        [[nodiscard]] auto save_workspace(this ClientDatabase& self, WorkspaceDocument const& doc)
            -> std::expected<void, std::string>;

        // Fast index-only outbound listing (never reads outbound_payloads).
        [[nodiscard]] auto list_outbound_summaries(
            this ClientDatabase& self,
            std::string_view subscription_id = {},
            std::string_view kind = {}) -> std::expected<std::vector<OutboundSummary>, std::string>;
        [[nodiscard]] auto load_outbound_payload(this ClientDatabase& self, std::string_view outbound_id)
            -> std::expected<std::optional<OutboundItem>, std::string>;
        [[nodiscard]] auto delete_outbound(this ClientDatabase& self, std::string_view outbound_id)
            -> std::expected<bool, std::string>;
        [[nodiscard]] auto set_outbound_pinned(this ClientDatabase& self, std::string_view outbound_id, bool pinned)
            -> std::expected<void, std::string>;
        [[nodiscard]] auto count_outbound_payloads(this ClientDatabase& self)
            -> std::expected<std::int64_t, std::string>;

        // Fast targeted update of group selected_target (persists 1ms PUT /v1/groups/{tag} & SSE/WS mirrors).
        [[nodiscard]] auto update_group_selected_target(
            this ClientDatabase& self, std::string_view group_id_or_tag, std::string_view selected_target)
            -> std::expected<bool, std::string>;

        // Ephemeral node telemetry keyed by outbound_id (never synced).
        [[nodiscard]] auto load_telemetry(this ClientDatabase& self)
            -> std::expected<TelemetryStoreData, std::string>;
        [[nodiscard]] auto save_telemetry(this ClientDatabase& self, TelemetryStoreData const& data)
            -> std::expected<void, std::string>;
        [[nodiscard]] auto upsert_node_telemetry(this ClientDatabase& self, NodeTelemetryRow const& row)
            -> std::expected<void, std::string>;
        [[nodiscard]] auto load_node_telemetry(this ClientDatabase& self)
            -> std::expected<std::vector<NodeTelemetryRow>, std::string>;

        // Hourly traffic ledger keyed by (bucket_hour, outbound_id).
        [[nodiscard]] auto record_traffic_delta(
            this ClientDatabase& self,
            std::int64_t bucket_hour,
            std::string_view outbound_id,
            std::int64_t upload_delta,
            std::int64_t download_delta) -> std::expected<void, std::string>;
        [[nodiscard]] auto query_traffic_ledger(
            this ClientDatabase& self,
            std::int64_t from_hour = 0,
            std::int64_t to_hour = std::numeric_limits<std::int64_t>::max(),
            std::string_view outbound_id = {}) -> std::expected<std::vector<TrafficLedgerRow>, std::string>;

        // Host-only KV store (NEVER synced; WebDAV/E2EE/LAN credentials MUST stay in 0600 secret files).
        [[nodiscard]] auto get_host_kv(this ClientDatabase& self, std::string_view key)
            -> std::expected<std::optional<std::string>, std::string>;
        [[nodiscard]] auto set_host_kv(this ClientDatabase& self, std::string_view key, std::string_view value_json)
            -> std::expected<void, std::string>;
        [[nodiscard]] auto delete_host_kv(this ClientDatabase& self, std::string_view key)
            -> std::expected<void, std::string>;

        // Atomically commits pulled workspace, host_kv checkpoint, and telemetry in a single SQLite transaction.
        [[nodiscard]] auto commit_pull_state_atomic(
            this ClientDatabase& self,
            WorkspaceDocument const& doc,
            std::string_view host_kv_key,
            std::string_view host_kv_json,
            TelemetryStoreData const& telemetry) -> std::expected<void, std::string>;

        // Reclaims SQLite page cache and performs a passive WAL checkpoint.
        [[nodiscard]] auto shrink_memory(this ClientDatabase& self) -> std::expected<void, std::string>;
    };

    // High-level Desktop stores backed by ClientDatabase + 0600 secret file isolation.
    [[nodiscard]] auto load_host_config_from_db(
        ClientDatabase& db,
        std::filesystem::path const& data_dir,
        std::filesystem::path const& secrets_dir,
        std::string_view control_socket,
        std::filesystem::path const& cache_dir = {},
        std::filesystem::path const& log_file = {}) -> DesktopHostConfig;
    [[nodiscard]] auto save_host_config_to_db(
        ClientDatabase& db,
        std::filesystem::path const& secrets_dir,
        DesktopHostConfig const& cfg) -> bool;

    [[nodiscard]] auto load_ui_prefs_from_db(ClientDatabase& db) -> std::optional<UiPrefs>;
    [[nodiscard]] auto save_ui_prefs_to_db(ClientDatabase& db, UiPrefs const& prefs) -> bool;

    // Shrinks SQLite caches + OS heap/working-set when hiding to tray.
    auto reclaim_process_memory(ClientDatabase* db) noexcept -> void;
}
