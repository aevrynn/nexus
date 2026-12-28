module desktop.workspace_sync;

import std;
import desktop.mini_json;
import desktop.desktop_host_config;

namespace desktop {
    auto set_webdav_target(DesktopHostConfig& host, std::string url, std::string username) -> void {
        if (host.webdav_url == url && host.webdav_username == username) return;
        host.webdav_url = std::move(url);
        host.webdav_username = std::move(username);
        host.webdav_last_etag.clear();
        host.webdav_last_revision = 0;
    }

    auto parse_sync_envelope_meta(std::string_view json_text) -> SyncEnvelopeMeta {
        auto parsed = json_parse(json_text);
        if (!parsed || !parsed->is_object()) return {};
        auto const& o = std::get<JsonObject>(parsed->data);
        auto const* revision = json_find(o, "revision");
        auto const* updated = json_find(o, "updated_at_ms");
        auto const* ciphertext = json_find(o, "ciphertext_b64");
        if (!revision || !revision->is_i64() || !updated || !updated->is_i64() ||
            !ciphertext || !ciphertext->is_string() || std::get<std::string>(ciphertext->data).empty()) return {};
        SyncEnvelopeMeta m{};
        m.format = json_get_string(o, "format");
        m.revision = std::get<std::int64_t>(revision->data);
        m.updated_at_ms = std::get<std::int64_t>(updated->data);
        if (m.format != "nexus-sync-v1" || m.revision < 0 || m.updated_at_ms < 0) return {};
        m.device_label = json_get_string(o, "device_label");
        m.valid = true;
        return m;
    }
}
