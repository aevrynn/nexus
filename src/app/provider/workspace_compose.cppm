// Unified single-source Nexus Workspace v2 compiler, matcher, share, sync & sandbox API.
export module provider.workspace_compose;
import std;
export import provider.types;
export import provider.workspace_types;

export namespace provider {
    /// Converts a ParsedProxy from provider::parse_subscription into a canonical WorkspaceNode.
    [[nodiscard]] auto parsed_proxy_to_workspace_node(ParsedProxy const& proxy) -> WorkspaceNode;

    /// Compiles canonical Workspace v2 JSON + HostConfig v2 JSON into validated KDL 2.0 via a single O(N) pass.
    [[nodiscard, gnu::cold]] auto compose_workspace(
        std::string_view workspace_json,
        std::string_view host_json,
        WorkspaceComposeOptions const& opts = {}) -> WorkspaceComposeResult;

    /// Sandboxed raw_kdl --host-override AST merge (injecting host inbounds/control/state/log/certificate/optional dns).
    [[nodiscard, gnu::cold]] auto compose_raw_kdl_override(
        std::string_view raw_kdl,
        std::string_view host_json,
        WorkspaceComposeOptions const& opts = {},
        std::string_view dns_workspace_json = {}) -> WorkspaceComposeResult;

    /// Canonical Core 5-tier identity-preserving subscription refresh + full_config group matching + single-TX dangling-ref reconciliation.
    [[nodiscard, gnu::cold]] auto refresh_workspace_subscription(
        std::string_view workspace_json,
        std::string_view subscription_payload,
        WorkspaceRefreshOptions const& opts) -> WorkspaceRefreshResult;

    /// Enforces single-TX dangling-reference policy in-place on a v2 Workspace (returns diagnostics).
    auto reconcile_workspace_references(Workspace& ws, std::vector<WorkspaceDiagnostic>& diagnostics,
                                        std::vector<std::string>& warnings) -> void;

    /// Prev-gen-safe orphan secret GC (deletes managed .secret/.pem/.ech files absent from active ∪ previous_generation).
    [[nodiscard, gnu::cold]] auto gc_orphan_secrets(
        std::string_view secrets_dir,
        std::vector<std::string> const& active_secrets,
        std::vector<std::string> const& previous_generation_secrets = {},
        std::vector<std::string> const& extra_protected_kdl = {}) -> SecretGcResult;

    /// Exports selected outbounds/groups (transitively, rejecting raw_configs) as nexus://share/v1/...
    [[nodiscard, gnu::cold]] auto export_workspace_share(
        std::string_view workspace_json,
        std::vector<std::string> const& target_ids) -> WorkspaceShareExportResult;

    /// Imports a nexus://share/v1/... v2 DAG bundle (forbidding raw_configs) into workspace_json (outputs v2).
    [[nodiscard, gnu::cold]] auto import_workspace_share(
        std::string_view workspace_json,
        std::string_view share_uri,
        std::string_view target_subscription_id = {}) -> WorkspaceShareImportResult;

    /// Encrypts canonical Workspace v2 JSON into a nexus-sync-v1 E2EE envelope for nexus-workspace-v2.enc.
    /// When secrets_dir is provided, managed secret files referenced by custom_kdl outbounds are bundled
    /// inside the encrypted payload and rewritten to portable sync-secret references.
    [[nodiscard, gnu::cold]] auto seal_workspace_sync(
        std::string_view workspace_json,
        std::string_view passphrase,
        std::string_view device_label = {},
        std::string_view secrets_dir = {}) -> WorkspaceSyncSealResult;

    /// Decrypts and verifies a nexus-sync-v1 E2EE envelope back into canonical Workspace v2 JSON.
    /// When the encrypted envelope bundles managed custom_kdl secrets, materializes them into secrets_dir
    /// and rewrites references to the destination paths.
    [[nodiscard]] auto open_workspace_sync(
        std::string_view envelope_json,
        std::string_view passphrase,
        std::string_view secrets_dir = {},
        bool dry_run = false) -> WorkspaceSyncOpenResult;

    struct StagedWorkspaceSyncOpen {
        WorkspaceSyncOpenResult result;
        std::shared_ptr<void> pending_secrets;
        [[nodiscard]] auto has_pending_secrets() const noexcept -> bool;
        [[nodiscard]] auto commit_secrets() -> std::expected<void, std::string>;
    };

    [[nodiscard, gnu::cold]] auto open_workspace_sync_staged(
        std::string_view envelope_json,
        std::string_view passphrase,
        std::string_view secrets_dir = {}) -> StagedWorkspaceSyncOpen;

    [[nodiscard]] auto serialize_compose_result_json(WorkspaceComposeResult const& result) -> std::string;
    /// Inspect an already published Android configuration on a service-only restart.
    [[nodiscard]] auto has_userspace_tailscale_endpoint(std::string_view kdl) -> bool;
    [[nodiscard]] auto serialize_refresh_result_json(WorkspaceRefreshResult const& result) -> std::string;
    [[nodiscard]] auto serialize_share_export_result_json(WorkspaceShareExportResult const& result) -> std::string;
    [[nodiscard]] auto serialize_share_import_result_json(WorkspaceShareImportResult const& result) -> std::string;
    [[nodiscard]] auto serialize_sync_seal_result_json(WorkspaceSyncSealResult const& result) -> std::string;
    [[nodiscard]] auto serialize_sync_open_result_json(WorkspaceSyncOpenResult const& result) -> std::string;
}
