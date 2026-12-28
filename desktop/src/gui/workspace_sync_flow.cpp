module desktop.window;

import std;
import crypto;
import desktop.bridge;
import provider.workspace_compose;
import diagnostics.udp_probe;
import desktop.slint;
import :models;
import :workspace;

namespace desktop_ui_helpers {
    auto sync_webdav_fields_to_ui(WorkspaceUiContext& ctx) -> void {
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        ws.set_sync_webdav_url(slint::SharedString(ctx.host.webdav_url));
        ws.set_sync_webdav_user(slint::SharedString(ctx.host.webdav_username));
        ws.set_sync_webdav_pass(slint::SharedString(ctx.host.webdav_password));
        ws.set_sync_passphrase(slint::SharedString(ctx.host.sync_passphrase));
        ws.set_sync_device_label(slint::SharedString(
            ctx.host.sync_device_label.empty() ? ctx.host.platform : ctx.host.sync_device_label));
    }

    static auto capture_webdav_fields_into(WorkspaceUiContext const& ctx, desktop::DesktopHostConfig& target) -> void {
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        desktop::set_webdav_target(target,
            std::string(trim_ascii_ws(std::string_view(ws.get_sync_webdav_url()))),
            std::string(trim_ascii_ws(std::string_view(ws.get_sync_webdav_user()))));
        target.webdav_password = std::string(ws.get_sync_webdav_pass());
        target.sync_passphrase = std::string(ws.get_sync_passphrase());
        target.sync_device_label = std::string(trim_ascii_ws(std::string_view(ws.get_sync_device_label())));
        if (target.sync_device_label.empty()) target.sync_device_label = target.platform;
    }

    static auto normalize_socks5_probe_endpoint(std::string_view listen) -> std::string {
        auto sv = trim_ascii_ws(listen);
        if (sv.starts_with("0.0.0.0:")) return "127.0.0.1:" + std::string(sv.substr(8));
        if (sv.starts_with("[::]:")) return "[::1]:" + std::string(sv.substr(5));
        return std::string(sv);
    }

    static auto wipe_text(std::string& text) noexcept -> void {
        if (!text.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(text.data()), text.size()});
        text.clear();
    }

    auto import_share_bundle_async(WorkspaceUiContext& ctx, std::string uri) -> void {
        bool const en = is_en_ui(ctx.ui);
        if (!require_writable_db(ctx)) return;
        if (!trim_ascii_ws(uri).starts_with("nexus://")) {
            push_toast(ctx.ui, tr(en, "分享链接无效", "Invalid share URI"), "error");
            return;
        }
        bool posted = ctx.worker.post([&ctx, doc = ctx.doc, uri = std::move(uri), en]() mutable {
            auto json = desktop::workspace_to_json(doc);
            auto res = provider::import_workspace_share(json, trim_ascii_ws(uri), "manual");
            wipe_text(json);
            wipe_text(uri);
            auto decode = [&]() -> std::expected<desktop::WorkspaceDocument, std::string> {
                if (!res.ok || res.workspace_json.empty())
                    return std::unexpected(res.errors.empty() ? tr(en, "导入失败", "Import failed") : std::move(res.errors.front()));
                return desktop::workspace_from_json(res.workspace_json);
            };
            auto parsed = decode();
            wipe_text(res.workspace_json);
            if (parsed && !res.imported_ids.empty() && active_proxy_selected_id(doc).empty())
                set_canonical_proxy_selected(*parsed, res.imported_ids.front());
            on_ui_thread(ctx.weak_ui, [&ctx, parsed = std::move(parsed), count = res.imported_ids.size(),
                                       revision = doc.revision, updated = doc.updated_at_ms, en](auto& s) mutable {
                if (!parsed) {
                    s->set_diagnostic_ok(false);
                    s->set_diagnostic_message(slint::SharedString(parsed.error()));
                    push_toast(*s, parsed.error(), "error");
                    return;
                }
                if (ctx.doc.revision != revision || ctx.doc.updated_at_ms != updated) {
                    push_toast(*s, tr(en, "本地配置已更改，请重新导入", "Workspace changed. Retry import."), "warn");
                    return;
                }
                ++parsed->revision;
                if (!commit_workspace_mutation(ctx, std::move(*parsed))) return;
                sync_workspace_to_ui(ctx);
                if (ctx.sync_tray) ctx.sync_tray();
                push_toast(*s, std::format("{} ({})", tr(en, "已导入分享包", "Imported bundle"), count), "success");
                recompose_active_workspace(ctx);
            });
        });
        if (!posted) push_toast(ctx.ui, tr(en, "无法启动导入", "Cannot start import"), "error");
    }

    static auto sync_failure(WorkspaceUiContext& ctx, std::string const& message) -> void {
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        ws.set_sync_busy(false);
        ws.set_sync_status_ok(false);
        ws.set_sync_status(slint::SharedString(message));
        push_toast(ctx.ui, message, "error");
    }

    static auto save_sync_settings(WorkspaceUiContext& ctx, bool run, bool force = false) -> bool {
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        if (ws.get_sync_busy()) return false;
        bool const en = is_en_ui(ctx.ui);
        auto host = ctx.host;
        capture_webdav_fields_into(ctx, host);
        if (run && (host.webdav_url.empty() || host.sync_passphrase.empty())) {
            sync_failure(ctx, tr(en, "需填写地址与口令", "URL & passphrase required"));
            return false;
        }
        if (!host.webdav_url.empty()) {
            if (auto valid = desktop::validate_webdav_url(host.webdav_url); !valid) {
                sync_failure(ctx, valid.error());
                return false;
            }
        }
        bool changed = host.webdav_url != ctx.host.webdav_url || host.webdav_username != ctx.host.webdav_username;
        if (changed) ws.set_sync_conflict_active(false);
        if (force && changed) {
            sync_failure(ctx, tr(en, "同步目标已更改，请重新同步", "Sync target changed. Retry sync."));
            return false;
        }
        std::string err;
        if (!commit_host_mutation(ctx, std::move(host), &err)) {
            ws.set_sync_status_ok(false);
            ws.set_sync_status(slint::SharedString(err));
            return false;
        }
        return true;
    }

    struct WorkspaceTransfer {
        desktop::WebDavSyncOutcome remote;
        std::optional<desktop::WorkspaceDocument> incoming;
        provider::StagedWorkspaceSyncOpen staged;
    };

    static auto transfer_workspace(desktop::WebDavConfig const& dav, desktop::WorkspaceDocument const& doc,
        std::string_view pass, std::string_view device, std::filesystem::path const& secrets_dir,
        std::filesystem::path const& backups_dir, bool pull, bool force, bool en)
        -> std::expected<WorkspaceTransfer, std::string> {
        WorkspaceTransfer transfer{};
        auto& remote = transfer.remote;
        auto secrets = desktop::os::path_to_utf8(secrets_dir);
        if (!pull) {
            auto json = desktop::workspace_to_json(doc);
            auto sealed = provider::seal_workspace_sync(json, pass, device, secrets);
            wipe_text(json);
            if (!sealed.ok || sealed.envelope_json.empty())
                return std::unexpected(sealed.errors.empty() ? tr(en, "加密失败", "Encrypt failed") : std::move(sealed.errors.front()));
            remote = desktop::webdav_push_envelope(dav, sealed.envelope_json, sealed.revision, force);
            return transfer;
        }
        remote = desktop::webdav_pull_envelope(dav, doc.revision, force);
        if (remote.status != desktop::WebDavSyncStatus::ok) return transfer;
        transfer.staged = provider::open_workspace_sync_staged(remote.envelope_json, pass, secrets);
        std::string{}.swap(remote.envelope_json);
        auto& result = transfer.staged.result;
        if (!result.ok || result.workspace_json.empty())
            return std::unexpected(result.errors.empty() ? tr(en, "解密失败", "Decrypt failed") : std::move(result.errors.front()));
        auto parsed = desktop::workspace_from_json(result.workspace_json);
        wipe_text(result.workspace_json);
        if (!parsed) return std::unexpected(std::move(parsed.error()));
        if (parsed->revision != result.revision || remote.remote_revision != result.revision)
            return std::unexpected(tr(en, "同步版本不一致", "Sync revision mismatch"));
        transfer.incoming.emplace(std::move(*parsed));
        result = {};
        auto local = desktop::workspace_to_json(doc);
        auto backup = desktop::backup_workspace_0600(local, backups_dir);
        wipe_text(local);
        if (backup.empty()) return std::unexpected(tr(en, "本地备份失败", "Backup failed"));
        return transfer;
    }

    static auto finish_workspace_transfer(WorkspaceUiContext& ctx, WorkspaceTransfer transfer,
        std::int64_t revision, std::int64_t updated, bool pull, bool en) -> void {
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        ws.set_sync_busy(false);
        auto& remote = transfer.remote;
        if (remote.status == desktop::WebDavSyncStatus::conflict) {
            auto detail = std::format("{} (rev {})", pull ? tr(en, "本地修改冲突", "Local conflict")
                                                          : tr(en, "远端版本冲突", "Remote conflict"),
                                      remote.remote_revision);
            ws.set_sync_conflict_active(true);
            ws.set_sync_conflict_detail(slint::SharedString(detail));
            ws.set_sync_status_ok(false);
            ws.set_sync_status(slint::SharedString(remote.message));
            push_toast(ctx.ui, detail, "warn");
            return;
        }
        if (remote.status != desktop::WebDavSyncStatus::ok) return sync_failure(ctx, remote.message);
        auto host = ctx.host;
        host.webdav_last_etag = std::move(remote.remote_etag);
        host.webdav_last_revision = remote.remote_revision;
        std::string error;
        if (pull) {
            if (ctx.doc.revision != revision || ctx.doc.updated_at_ms != updated)
                return sync_failure(ctx, tr(en, "本地配置已更改，请重新拉取", "Workspace changed. Retry pull."));
            auto& incoming = *transfer.incoming;
            auto telemetry = ctx.telemetry;
            std::unordered_set<std::string> live;
            live.reserve(incoming.outbounds.size());
            for (auto const& o : incoming.outbounds) live.insert(o.id);
            (void)desktop::prune_telemetry_entries(telemetry, live);
            if (!ctx.db) return sync_failure(ctx, storage_error_text(ctx));
            if (auto ok = transfer.staged.commit_secrets(); !ok) return sync_failure(ctx, ok.error());
            if (!try_commit_pull_state(ctx.db, ctx.secrets_dir, ctx.doc, ctx.host, ctx.telemetry,
                                       std::move(incoming), std::move(host), std::move(telemetry),
                                       &error, &ctx.host_transition_busy)) {
                auto msg = storage_error_text(ctx, error);
                ctx.ui.set_diagnostic_ok(false);
                ctx.ui.set_diagnostic_message(slint::SharedString(msg));
                return sync_failure(ctx, msg);
            }
            sync_workspace_to_ui(ctx);
            if (ctx.sync_tray) ctx.sync_tray();
        } else if (!commit_host_mutation(ctx, std::move(host), &error)) {
            ws.set_sync_status_ok(false);
            ws.set_sync_status(slint::SharedString(error));
            return;
        }
        auto msg = std::format("{} (v{})", pull ? tr(en, "已拉取", "Pulled") : tr(en, "已推送", "Pushed"),
                               remote.remote_revision);
        ws.set_sync_status_ok(true);
        ws.set_sync_status(slint::SharedString(msg));
        ws.set_sync_conflict_active(false);
        push_toast(ctx.ui, msg, "success");
        if (pull) recompose_active_workspace(ctx);
    }

    static auto start_workspace_transfer(WorkspaceUiContext& ctx, bool pull, bool force) -> void {
        if (!save_sync_settings(ctx, true, force)) return;
        if (!pull && !persist_workspace_db(ctx)) return sync_failure(ctx, storage_error_text(ctx));
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        ws.set_sync_busy(true);
        ws.set_sync_conflict_active(false);
        auto en = is_en_ui(ctx.ui);
        desktop::WebDavConfig dav{ctx.host.webdav_url, ctx.host.webdav_username, ctx.host.webdav_password,
                                  ctx.host.webdav_last_etag, ctx.host.webdav_last_revision};
        bool posted = ctx.worker.post([&ctx, doc = ctx.doc, dav = std::move(dav), pass = ctx.host.sync_passphrase,
                                       device = ctx.host.sync_device_label, backups = ctx.paths.data_dir / "backups",
                                       secrets = ctx.secrets_dir.empty() ? ctx.paths.secrets_dir() : ctx.secrets_dir,
                                       pull, force, en]() mutable {
            auto run = [&]() -> std::expected<WorkspaceTransfer, std::string> {
                try { return transfer_workspace(dav, doc, pass, device, secrets, backups, pull, force, en); }
                catch (...) { return std::unexpected(tr(en, "同步失败", "Sync failed")); }
            };
            auto result = run();
            wipe_text(pass);
            wipe_text(dav.password);
            auto apply = [&ctx, weak = ctx.weak_ui, result = std::move(result), url = std::move(dav.url),
                          user = std::move(dav.username), revision = doc.revision, updated = doc.updated_at_ms, pull, en]() mutable {
                auto strong = weak.lock();
                if (!strong) return;
                if (ctx.host.webdav_url != url || ctx.host.webdav_username != user)
                    return sync_failure(ctx, tr(en, "同步目标已更改，请重新同步", "Sync target changed. Retry sync."));
                if (!result) return sync_failure(ctx, result.error());
                finish_workspace_transfer(ctx, std::move(*result), revision, updated, pull, en);
            };
            on_ui_thread(ctx.weak_ui, [&ctx, apply = std::move(apply)](auto&) mutable {
                if (ctx.host_transition_busy.load(std::memory_order_acquire))
                    ctx.deferred_host_commits.emplace_back(std::move(apply));
                else apply();
            });
        });
        if (!posted) sync_failure(ctx, tr(en, "无法启动同步", "Cannot start sync"));
    }

    auto bind_workspace_sync_callbacks(WorkspaceUiContext& ctx) -> void {
        sync_webdav_fields_to_ui(ctx);
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        ws.on_export_outbound_share([&ctx](slint::SharedString id_s) {
            bool const en = is_en_ui(ctx.ui);
            std::string id(id_s);
            if (id.empty()) return;
            bool posted = ctx.worker.post([&ctx, doc = ctx.doc, id = std::move(id), en]() mutable {
                auto json = desktop::workspace_to_json(doc);
                auto res = provider::export_workspace_share(json, {std::move(id)});
                wipe_text(json);
                bool const ok = res.ok && !res.uri.empty();
                bool const copied = ok && desktop::os::copy_text_to_clipboard(res.uri);
                wipe_text(res.uri);
                auto msg = ok ? (copied ? tr(en, "已复制分享链接", "Share URI copied") : tr(en, "复制失败", "Copy failed"))
                              : (res.errors.empty() ? tr(en, "导出失败", "Export failed") : std::move(res.errors.front()));
                on_ui_thread(ctx.weak_ui, [msg = std::move(msg), copied, ok](auto& s) {
                    push_toast(*s, msg, copied ? "success" : ok ? "warn" : "error");
                });
            });
            if (!posted) push_toast(ctx.ui, tr(en, "无法启动导出", "Cannot start export"), "error");
        });
        ws.on_save_sync_settings([&ctx] {
            if (!save_sync_settings(ctx, false)) return;
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            auto msg = tr(is_en_ui(ctx.ui), "已保存同步设置", "Sync saved");
            g.set_sync_status_ok(true);
            g.set_sync_status(slint::SharedString(msg));
            push_toast(ctx.ui, msg, "success");
        });
        ws.on_dismiss_sync_conflict([&ctx] {
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            g.set_sync_conflict_active(false);
            g.set_sync_conflict_detail(slint::SharedString(""));
        });
        ws.on_sync_push([&ctx](bool force) { start_workspace_transfer(ctx, false, force); });
        ws.on_sync_pull([&ctx](bool force) { start_workspace_transfer(ctx, true, force); });

        ws.on_run_udp_probe([&ctx](slint::SharedString kind_s) {
            bool const en = is_en_ui(ctx.ui);
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            if (g.get_udp_probe_busy()) return;
            std::string kind(kind_s);
            std::string socks5;
            if (ctx.supervisor.running()) {
                if (ctx.host.enable_mixed && !ctx.host.mixed_listen.empty()) {
                    socks5 = normalize_socks5_probe_endpoint(ctx.host.mixed_listen);
                } else if (ctx.host.enable_socks && !ctx.host.socks_listen.empty()) {
                    socks5 = normalize_socks5_probe_endpoint(ctx.host.socks_listen);
                } else if (!ctx.host.second_local_listen.empty()) {
                    socks5 = normalize_socks5_probe_endpoint(ctx.host.second_local_listen);
                }
            }
            g.set_udp_probe_busy(true);
            g.set_udp_probe_result(slint::SharedString(tr(en, "检测中…", "Checking…")));
            g.set_udp_probe_ok(true);
            bool posted = ctx.worker.post([&ctx, kind = std::move(kind), socks5 = std::move(socks5), en]() mutable {
                auto res = diagnostics::run_udp_probe({.kind = std::move(kind), .socks5_proxy = std::move(socks5)});
                on_ui_thread(ctx.weak_ui, [res = std::move(res), en](auto& s) {
                    auto const& st = s->template global<nexus_ui::WorkspaceState>();
                    st.set_udp_probe_busy(false);
                    st.set_udp_probe_ok(res.ok);
                    std::string line = res.ok
                        ? std::format("[{}] {} ms · {}", res.kind, res.rtt_ms, res.via_socks5 ? "SOCKS5" : "Direct")
                        : std::format("[{}] {}", res.kind, res.error.empty() ? tr(en, "超时", "Timeout") : res.error);
                    st.set_udp_probe_result(slint::SharedString(line));
                    push_toast(*s, line, res.ok ? "success" : "error");
                });
            });
            if (!posted) g.set_udp_probe_busy(false);
        });
    }
}
