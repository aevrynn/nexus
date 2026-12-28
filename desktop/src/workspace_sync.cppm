export module desktop.workspace_sync;

import std;
import provider.workspace_types;
import desktop.desktop_host_config;

export namespace desktop {
    using provider::kWorkspaceSyncBlobV2;

    struct SyncEnvelopeMeta {
        bool valid = false;
        std::string format;
        std::int64_t revision = 0;
        std::int64_t updated_at_ms = 0;
        std::string device_label;
    };

    struct WebDavConfig {
        std::string url;
        std::string username;
        std::string password;
        std::string last_etag;
        std::int64_t last_revision = 0;
    };

    struct WebDavResponse {
        bool transport_ok = false;
        int status_code = 0;
        std::string etag;
        std::string body;
        std::string error;
    };

    enum class WebDavSyncStatus { ok, conflict, not_found, error };

    struct WebDavSyncOutcome {
        WebDavSyncStatus status = WebDavSyncStatus::error;
        std::string remote_etag;
        std::int64_t remote_revision = 0;
        std::int64_t remote_updated_at_ms = 0;
        std::string remote_device_label;
        std::string envelope_json;
        std::string message;
    };

    // ETags and revisions belong to one remote account and resource.
    auto set_webdav_target(DesktopHostConfig& host, std::string url, std::string username) -> void;

    [[nodiscard]] auto parse_sync_envelope_meta(std::string_view json_text) -> SyncEnvelopeMeta;

    [[nodiscard]] auto validate_webdav_url(std::string_view url) -> std::expected<std::string, std::string>;

    [[nodiscard]] auto webdav_request(
        std::string_view method,
        std::string_view url,
        std::string_view username,
        std::string_view password,
        std::span<std::pair<std::string, std::string> const> extra_headers = {},
        std::string_view body = {}) -> WebDavResponse;

    [[nodiscard]] auto webdav_push_envelope(
        WebDavConfig const& cfg,
        std::string_view envelope_json,
        std::int64_t local_revision,
        bool force_overwrite = false) -> WebDavSyncOutcome;

    [[nodiscard]] auto webdav_pull_envelope(
        WebDavConfig const& cfg,
        std::int64_t local_revision = 0,
        bool force_pull = false) -> WebDavSyncOutcome;

    [[nodiscard]] auto backup_workspace_0600(
        std::string_view workspace_json,
        std::filesystem::path const& backups_dir,
        std::size_t max_keep = 5) -> std::string;
}
