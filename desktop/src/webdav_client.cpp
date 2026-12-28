module desktop.workspace_sync;

import std;
import :webdav;
import desktop.os;

namespace desktop {
    namespace {
        struct RemoteEnvelopeUrls {
            std::string dir_url;
            std::string primary_url;
        };

        auto percent_decode_ascii(std::string_view s) -> std::string {
            auto hex_val = [](char c) noexcept -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            std::string out;
            out.reserve(s.size());
            for (std::size_t i = 0; i < s.size(); ++i) {
                if (s[i] == '%' && i + 2 < s.size()) {
                    int hi = hex_val(s[i + 1]);
                    int lo = hex_val(s[i + 2]);
                    if (hi >= 0 && lo >= 0) {
                        out.push_back(static_cast<char>((hi << 4) | lo));
                        i += 2;
                        continue;
                    }
                }
                out.push_back(s[i]);
            }
            return out;
        }

        auto is_legacy_v1_target_url(std::string_view url) -> bool {
            auto end = url.find_first_of("?#");
            auto base = (end == std::string_view::npos) ? url : url.substr(0, end);
            auto scheme = base.find("://");
            auto path_start = (scheme == std::string_view::npos) ? base.find('/') : base.find('/', scheme + 3);
            if (path_start == std::string_view::npos) return false;
            auto decoded_path = percent_decode_ascii(base.substr(path_start));
            std::string_view pv = decoded_path;
            while (!pv.empty() && pv.back() == '/') pv.remove_suffix(1);
            auto slash = pv.rfind('/');
            auto leaf = (slash == std::string_view::npos) ? pv : pv.substr(slash + 1);
            return webdav_detail::lower_ascii(leaf) == "nexus-workspace-v1.enc";
        }

        auto resolve_remote_envelope_urls(std::string_view validated_url) -> RemoteEnvelopeUrls {
            auto hash = validated_url.find('#');
            auto no_frag = (hash == std::string_view::npos) ? validated_url : validated_url.substr(0, hash);
            auto q = no_frag.find('?');
            std::string base(q == std::string_view::npos ? no_frag : no_frag.substr(0, q));
            std::string query(q == std::string_view::npos ? std::string_view{} : no_frag.substr(q));
            auto scheme = base.find("://");
            if (scheme != std::string::npos && base.find('/', scheme + 3) == std::string::npos) {
                base.push_back('/');
            }
            if (webdav_detail::lower_ascii(base).ends_with(".enc")) {
                auto slash = base.rfind('/');
                std::string dir = (slash != std::string::npos) ? (base.substr(0, slash + 1) + query) : std::string{};
                return {std::move(dir), base + query};
            }
            if (!base.ends_with('/')) base.push_back('/');
            return {base + query, base + std::string(kWorkspaceSyncBlobV2) + query};
        }

        auto is_workspace_backup(std::string_view name) -> bool {
            if (!name.starts_with("workspace-backup-") || !name.ends_with(".json")) return false;
            name.remove_prefix(std::string_view("workspace-backup-").size());
            name.remove_suffix(5);
            auto digits = [](char ch) { return ch >= '0' && ch <= '9'; };
            return name.size() >= 23 && name[16] == '-' &&
                std::ranges::all_of(name.substr(0, 16), digits) && std::ranges::all_of(name.substr(17), digits);
        }

        auto prune_old_backups(std::filesystem::path const& backups_dir, std::size_t max_keep) -> void {
            std::error_code ec;
            std::vector<std::filesystem::path> files;
            std::filesystem::directory_iterator it(backups_dir, ec), end;
            for (; !ec && it != end; it.increment(ec)) {
                if (!is_workspace_backup(os::path_to_utf8(it->path().filename()))) continue;
                auto st = it->symlink_status(ec);
                if (ec) return;
                if (std::filesystem::is_regular_file(st)) files.push_back(it->path());
            }
            if (ec || files.size() <= max_keep) return;
            std::ranges::sort(files);
            for (std::size_t i = 0; i < files.size() - max_keep; ++i)
                std::filesystem::remove(files[i], ec);
        }

        auto strong_etag(std::string_view tag) -> bool {
            return tag.size() >= 2 && tag.front() == '"' && tag.back() == '"' &&
                std::ranges::all_of(tag.substr(1, tag.size() - 2), [](unsigned char c) {
                    return c >= 0x21 && c != '"' && c != 0x7f;
                });
        }

        auto remote_conflict(WebDavConfig const& cfg, std::string_view file_url, std::int64_t local_revision,
                             bool precondition_failed) -> WebDavSyncOutcome {
            WebDavSyncOutcome out{};
            auto get = webdav_request("GET", file_url, cfg.username, cfg.password);
            if (!get.transport_ok || get.status_code < 200 || get.status_code >= 300) {
                if (precondition_failed) {
                    out.status = WebDavSyncStatus::conflict;
                    out.message = "Remote snapshot changed concurrently (HTTP 412)";
                } else {
                    out.message = !get.transport_ok
                        ? (get.error.empty() ? "WebDAV GET failed during conflict check" : std::move(get.error))
                        : std::format("WebDAV GET failed during conflict check (HTTP {})", get.status_code);
                }
                return out;
            }
            auto meta = parse_sync_envelope_meta(get.body);
            out.status = WebDavSyncStatus::conflict;
            out.remote_etag = std::move(get.etag);
            out.remote_revision = meta.revision;
            out.remote_updated_at_ms = meta.updated_at_ms;
            out.remote_device_label = std::move(meta.device_label);
            out.message = meta.valid
                ? std::format("Remote sync conflict (remote rev {}, local rev {})", meta.revision, local_revision)
                : "Remote snapshot is corrupt or unrecognized";
            return out;
        }
    }

    auto backup_workspace_0600(
        std::string_view workspace_json, std::filesystem::path const& backups_dir, std::size_t max_keep) -> std::string {
        if (workspace_json.empty() || backups_dir.empty() || !max_keep) return {};
        std::error_code ec;
        if (auto parent = backups_dir.parent_path(); !parent.empty()) std::filesystem::create_directories(parent, ec);
        if (ec || !os::create_private_dir_exclusive(backups_dir) ||
            !os::secure_verify_private_dir(backups_dir, "workspace backups")) return {};
        static std::atomic<std::uint64_t> seq{0};
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        auto dst = backups_dir / std::format("workspace-backup-{:016d}-{:06d}.json", ms, seq.fetch_add(1, std::memory_order_relaxed));
        if (!os::write_file_exclusive_0600(dst, workspace_json, true)) return {};
        prune_old_backups(backups_dir, max_keep);
        return os::path_to_utf8(dst);
    }

    auto validate_webdav_url(std::string_view url) -> std::expected<std::string, std::string> {
        auto parsed = webdav_detail::parse_dav_url(url);
        if (!parsed) return std::unexpected(parsed.error());
        auto trimmed = webdav_detail::trim(url);
        if (is_legacy_v1_target_url(trimmed)) {
            return std::unexpected("Legacy v1 sync target URL is unsupported; enter a WebDAV directory URL instead");
        }
        return std::string(trimmed);
    }

    auto webdav_request(
        std::string_view method,
        std::string_view url,
        std::string_view username,
        std::string_view password,
        std::span<std::pair<std::string, std::string> const> extra_headers,
        std::string_view body) -> WebDavResponse {
        WebDavResponse err{};
        if (method.empty() || webdav_detail::has_ctl(method) ||
            webdav_detail::has_ctl(username) || webdav_detail::has_ctl(password)) {
            err.error = "invalid WebDAV method or credentials";
            return err;
        }
        for (auto const& [k, v] : extra_headers) {
            if (k.empty() || webdav_detail::has_ctl(k) || webdav_detail::has_ctl(v)) {
                err.error = "invalid WebDAV header";
                return err;
            }
        }
        auto parsed = webdav_detail::parse_dav_url(url);
        if (!parsed) { err.error = parsed.error(); return err; }
        return webdav_detail::execute_http(*parsed, method, webdav_detail::trim(url), username, password, extra_headers, body);
    }

    auto webdav_push_envelope(
        WebDavConfig const& cfg,
        std::string_view envelope_json,
        std::int64_t local_revision,
        bool force_overwrite) -> WebDavSyncOutcome {
        WebDavSyncOutcome out{};
        auto vurl = validate_webdav_url(cfg.url);
        if (!vurl) { out.message = vurl.error(); return out; }
        auto urls = resolve_remote_envelope_urls(*vurl);
        auto const& dir_url = urls.dir_url;
        auto const& file_url = urls.primary_url;

        auto head = webdav_request("HEAD", file_url, cfg.username, cfg.password);
        if (!head.transport_ok) { out.message = head.error.empty() ? "WebDAV HEAD failed" : head.error; return out; }
        if (head.status_code == 401 || head.status_code == 403) {
            out.message = std::format("WebDAV authentication failed (HTTP {})", head.status_code);
            return out;
        }

        std::vector<std::pair<std::string, std::string>> put_hdrs{{"Content-Type", "application/json"}};
        if (head.status_code == 404) {
            if (!dir_url.empty()) (void)webdav_request("MKCOL", dir_url, cfg.username, cfg.password);
            if (!force_overwrite) put_hdrs.emplace_back("If-None-Match", "*");
        } else if (head.status_code >= 200 && head.status_code < 300) {
            if (!force_overwrite) {
                if (!strong_etag(head.etag) || head.etag != cfg.last_etag)
                    return remote_conflict(cfg, file_url, local_revision, false);
                put_hdrs.emplace_back("If-Match", std::move(head.etag));
            }
        } else {
            out.message = std::format("WebDAV HEAD returned HTTP {}", head.status_code);
            return out;
        }

        auto put = webdav_request("PUT", file_url, cfg.username, cfg.password, put_hdrs, envelope_json);
        if (!put.transport_ok) { out.message = put.error.empty() ? "WebDAV PUT failed" : put.error; return out; }
        if (put.status_code == 412) return remote_conflict(cfg, file_url, local_revision, true);
        if (put.status_code < 200 || put.status_code >= 300) {
            out.message = std::format("WebDAV PUT failed (HTTP {})", put.status_code);
            return out;
        }
        out.status = WebDavSyncStatus::ok;
        // A later HEAD may already describe another writer's snapshot.
        if (strong_etag(put.etag)) out.remote_etag = std::move(put.etag);
        else {
            auto current = webdav_request("GET", file_url, cfg.username, cfg.password);
            if (current.transport_ok && current.status_code == 200 && current.body == envelope_json && strong_etag(current.etag))
                out.remote_etag = std::move(current.etag);
        }
        out.remote_revision = local_revision;
        out.message = "Encrypted snapshot uploaded";
        return out;
    }

    auto webdav_pull_envelope(
        WebDavConfig const& cfg,
        std::int64_t local_revision,
        bool force_pull) -> WebDavSyncOutcome {
        WebDavSyncOutcome out{};
        auto vurl = validate_webdav_url(cfg.url);
        if (!vurl) { out.message = vurl.error(); return out; }
        auto urls = resolve_remote_envelope_urls(*vurl);
        auto get = webdav_request("GET", urls.primary_url, cfg.username, cfg.password);
        if (!get.transport_ok) { out.message = get.error.empty() ? "WebDAV GET failed" : get.error; return out; }
        if (get.status_code == 404) { out.status = WebDavSyncStatus::not_found; out.message = "No remote snapshot found"; return out; }
        if (get.status_code < 200 || get.status_code >= 300) {
            out.message = std::format("WebDAV GET failed (HTTP {})", get.status_code);
            return out;
        }
        auto meta = parse_sync_envelope_meta(get.body);
        if (!meta.valid) { out.message = "Remote file is not a valid encrypted sync snapshot"; return out; }

        if (strong_etag(get.etag)) out.remote_etag = std::move(get.etag);
        out.remote_revision = meta.revision;
        out.remote_updated_at_ms = meta.updated_at_ms;
        out.remote_device_label = std::move(meta.device_label);
        bool const pull_conflict =
            (cfg.last_revision > 0 && local_revision > cfg.last_revision) ||
            (cfg.last_revision == 0 && local_revision > 1) ||
            (local_revision > 1 && meta.revision < local_revision);
        if (!force_pull && pull_conflict) {
            out.status = WebDavSyncStatus::conflict;
            out.message = std::format("Local configuration has unsynced edits or newer revision (local rev {}, remote rev {})",
                                      local_revision, meta.revision);
            return out;
        }
        out.status = WebDavSyncStatus::ok;
        out.envelope_json = std::move(get.body);
        out.message = "Remote encrypted snapshot downloaded";
        return out;
    }
}
