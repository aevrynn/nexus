module desktop.window;

import std;
import desktop.bridge;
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
        target.webdav_url = std::string(trim_ascii_ws(std::string_view(ws.get_sync_webdav_url())));
        target.webdav_username = std::string(trim_ascii_ws(std::string_view(ws.get_sync_webdav_user())));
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

    auto import_share_bundle_async(WorkspaceUiContext& ctx, std::string uri) -> void {
        bool const en = is_en_ui(ctx.ui);
        if (!require_writable_db(ctx)) return;
        uri = std::string(trim_ascii_ws(uri));
        if (!uri.starts_with("nexus://")) {
            push_toast(ctx.ui, tr(en, "分享链接无效", "Invalid share URI"), "error");
            return;
        }
        auto doc_snap = ctx.doc;
        auto const data_dir = ctx.paths.data_dir;
        auto const secrets_dir = ctx.secrets_dir.empty() ? ctx.paths.secrets_dir() : ctx.secrets_dir;
        ctx.worker.post([&ctx, doc_snap = std::move(doc_snap), data_dir, secrets_dir, uri = std::move(uri), en]() mutable {
            auto ws_tmp = make_temp_compose_workspace(data_dir, doc_snap);
            desktop::ShareImportResult res{};
            if (ws_tmp.ok) {
                res = desktop::import_share_via_core(
                    ctx.supervisor.binary_path(), ws_tmp.path, uri, "manual", {}, secrets_dir);
            } else {
                res.errors.push_back(tr(en, "临时文件失败", "Temp file error"));
            }
            ws_tmp.wipe_and_remove();
            for (volatile char& ch : uri) ch = '\0';
            uri.clear();
            on_ui_thread(ctx.weak_ui, [&ctx, res = std::move(res), en](auto& s) mutable {
                if (!res.ok || res.workspace_json.empty()) {
                    auto err = res.errors.empty() ? tr(en, "导入失败", "Import failed") : res.errors.front();
                    s->set_diagnostic_ok(false); s->set_diagnostic_message(slint::SharedString(err));
                    push_toast(*s, err, "error");
                    return;
                }
                auto parsed = desktop::workspace_from_json(res.workspace_json);
                if (!parsed) { push_toast(*s, parsed.error(), "error"); return; }
                auto next_doc = std::move(*parsed);
                desktop::ensure_workspace_v2_invariants(next_doc);
                ++next_doc.revision;
                if (!res.imported_ids.empty() && active_proxy_selected_id(next_doc).empty()) {
                    set_canonical_proxy_selected(next_doc, res.imported_ids.front());
                }
                if (!commit_workspace_mutation(ctx, std::move(next_doc))) return;
                sync_workspace_to_ui(ctx);
                if (ctx.sync_tray) ctx.sync_tray();
                push_toast(*s, std::format("{} ({})", tr(en, "已导入分享包", "Imported bundle"), res.imported_ids.size()), "success");
                recompose_active_workspace(ctx);
            });
        });
    }

    auto bind_workspace_sync_callbacks(WorkspaceUiContext& ctx) -> void {
        sync_webdav_fields_to_ui(ctx);
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();

        ws.on_export_outbound_share([&ctx](slint::SharedString id_s) {
            bool const en = is_en_ui(ctx.ui);
            std::string id(id_s);
            if (id.empty()) return;
            auto doc_snap = ctx.doc;
            auto const data_dir = ctx.paths.data_dir;
            ctx.worker.post([&ctx, doc_snap = std::move(doc_snap), data_dir, id = std::move(id), en]() mutable {
                auto ws_tmp = make_temp_compose_workspace(data_dir, doc_snap);
                desktop::ShareExportResult res{};
                if (ws_tmp.ok) {
                    std::array<std::string, 1> ids{id};
                    res = desktop::export_share_via_core(ctx.supervisor.binary_path(), ws_tmp.path, ids);
                } else {
                    res.errors.push_back(tr(en, "临时文件失败", "Temp file error"));
                }
                ws_tmp.wipe_and_remove();
                bool copied = (res.ok && !res.uri.empty()) && desktop::os::copy_text_to_clipboard(res.uri);
                on_ui_thread(ctx.weak_ui, [res = std::move(res), copied, en](auto& s) {
                    if (res.ok && !res.uri.empty()) {
                        auto msg = copied ? tr(en, "已复制分享链接", "Share URI copied") : tr(en, "复制失败", "Copy failed");
                        push_toast(*s, msg, copied ? "success" : "warn");
                    } else {
                        auto err = res.errors.empty() ? tr(en, "导出失败", "Export failed") : res.errors.front();
                        push_toast(*s, err, "error");
                    }
                });
            });
        });

        ws.on_save_sync_settings([&ctx] {
            bool const en = is_en_ui(ctx.ui);
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            auto next_host = ctx.host;
            capture_webdav_fields_into(ctx, next_host);
            if (!next_host.webdav_url.empty()) {
                if (auto v = desktop::validate_webdav_url(next_host.webdav_url); !v) {
                    g.set_sync_status_ok(false); g.set_sync_status(slint::SharedString(v.error()));
                    push_toast(ctx.ui, v.error(), "error");
                    return;
                }
            }
            std::string err;
            bool ok = commit_host_mutation(ctx, std::move(next_host), &err);
            auto msg = ok ? tr(en, "已保存同步设置", "Sync saved") : err;
            g.set_sync_status_ok(ok); g.set_sync_status(slint::SharedString(msg));
            if (ok) push_toast(ctx.ui, msg, "success");
        });

        ws.on_dismiss_sync_conflict([&ctx] {
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            g.set_sync_conflict_active(false);
            g.set_sync_conflict_detail(slint::SharedString(""));
        });

        ws.on_sync_push([&ctx](bool force_overwrite) {
            bool const en = is_en_ui(ctx.ui);
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            if (g.get_sync_busy()) return;
            if (!ctx.db) {
                auto msg = storage_error_text(ctx);
                g.set_sync_status_ok(false); g.set_sync_status(slint::SharedString(msg));
                (void)require_writable_db(ctx);
                return;
            }
            auto next_host = ctx.host;
            capture_webdav_fields_into(ctx, next_host);
            if (next_host.webdav_url.empty() || next_host.sync_passphrase.empty()) {
                auto msg = tr(en, "需填写地址与口令", "URL & passphrase required");
                g.set_sync_status_ok(false); g.set_sync_status(slint::SharedString(msg));
                push_toast(ctx.ui, msg, "error");
                return;
            }
            if (auto v = desktop::validate_webdav_url(next_host.webdav_url); !v) {
                g.set_sync_status_ok(false); g.set_sync_status(slint::SharedString(v.error()));
                push_toast(ctx.ui, v.error(), "error");
                return;
            }
            std::string err;
            if (!commit_host_mutation(ctx, std::move(next_host), &err)) {
                g.set_sync_status_ok(false); g.set_sync_status(slint::SharedString(err));
                return;
            }
            if (!persist_workspace_db(ctx)) {
                auto msg = storage_error_text(ctx);
                g.set_sync_status_ok(false); g.set_sync_status(slint::SharedString(msg));
                push_toast(ctx.ui, msg, "error");
                return;
            }
            auto doc_snap = ctx.doc;
            auto const data_dir = ctx.paths.data_dir;
            auto const secrets_dir = ctx.secrets_dir.empty() ? ctx.paths.secrets_dir() : ctx.secrets_dir;
            g.set_sync_busy(true);
            g.set_sync_conflict_active(false);
            desktop::WebDavConfig dav{ctx.host.webdav_url, ctx.host.webdav_username, ctx.host.webdav_password,
                                      ctx.host.webdav_last_etag, ctx.host.webdav_last_revision};
            std::string pass = ctx.host.sync_passphrase, dev = ctx.host.sync_device_label;
            std::int64_t rev = ctx.doc.revision;
            bool posted = ctx.worker.post([&ctx, doc_snap = std::move(doc_snap), data_dir, secrets_dir, dav = std::move(dav),
                                           pass = std::move(pass), dev = std::move(dev), rev, force_overwrite, en]() mutable {
                auto ws_tmp = make_temp_compose_workspace(data_dir, doc_snap);
                desktop::SyncSealResult sealed{};
                if (ws_tmp.ok) sealed = desktop::seal_sync_via_core(ctx.supervisor.binary_path(), ws_tmp.path, pass, dev, secrets_dir);
                ws_tmp.wipe_and_remove();
                for (volatile char& ch : pass) ch = '\0';
                pass.clear();
                if (!sealed.ok || sealed.envelope_json.empty()) {
                    auto err = sealed.errors.empty() ? tr(en, "加密失败", "Encrypt failed") : sealed.errors.front();
                    on_ui_thread(ctx.weak_ui, [err = std::move(err)](auto& s) {
                        auto const& st = s->template global<nexus_ui::WorkspaceState>();
                        st.set_sync_busy(false); st.set_sync_status_ok(false); st.set_sync_status(slint::SharedString(err));
                        push_toast(*s, err, "error");
                    });
                    return;
                }
                auto pushed = desktop::webdav_push_envelope(dav, sealed.envelope_json, sealed.revision > 0 ? sealed.revision : rev, force_overwrite);
                on_ui_thread(ctx.weak_ui, [&ctx, pushed = std::move(pushed), en](auto&) mutable {
                    auto apply_push = [&ctx, weak = ctx.weak_ui, pushed = std::move(pushed), en]() mutable {
                        auto strong = weak.lock();
                        if (!strong) return;
                        auto& s = **strong;
                        auto const& st = s.template global<nexus_ui::WorkspaceState>();
                        st.set_sync_busy(false);
                        if (pushed.status == desktop::WebDavSyncStatus::ok) {
                            auto updated_host = ctx.host;
                            updated_host.webdav_last_etag = pushed.remote_etag;
                            updated_host.webdav_last_revision = pushed.remote_revision;
                            std::string cerr;
                            if (!commit_host_mutation(ctx, std::move(updated_host), &cerr)) {
                                st.set_sync_status_ok(false); st.set_sync_status(slint::SharedString(cerr));
                                return;
                            }
                            auto msg = std::format("{} (v{})", tr(en, "已推送", "Pushed"), pushed.remote_revision);
                            st.set_sync_status_ok(true); st.set_sync_status(slint::SharedString(msg));
                            st.set_sync_conflict_active(false);
                            push_toast(s, msg, "success");
                        } else if (pushed.status == desktop::WebDavSyncStatus::conflict) {
                            auto detail = std::format("{} (rev {})", tr(en, "远端版本冲突", "Remote conflict"), pushed.remote_revision);
                            st.set_sync_conflict_active(true); st.set_sync_conflict_detail(slint::SharedString(detail));
                            st.set_sync_status_ok(false); st.set_sync_status(slint::SharedString(pushed.message));
                            push_toast(s, detail, "warn");
                        } else {
                            st.set_sync_status_ok(false); st.set_sync_status(slint::SharedString(pushed.message));
                            push_toast(s, pushed.message, "error");
                        }
                    };
                    if (ctx.host_transition_busy.load(std::memory_order_acquire)) {
                        ctx.deferred_host_commits.push_back(std::move(apply_push));
                    } else {
                        apply_push();
                    }
                });
            });
            if (!posted) g.set_sync_busy(false);
        });

        ws.on_sync_pull([&ctx](bool force_pull) {
            bool const en = is_en_ui(ctx.ui);
            auto const& g = ctx.ui.global<nexus_ui::WorkspaceState>();
            if (g.get_sync_busy()) return;
            if (!ctx.db) {
                auto msg = storage_error_text(ctx);
                g.set_sync_status_ok(false); g.set_sync_status(slint::SharedString(msg));
                (void)require_writable_db(ctx);
                return;
            }
            auto next_host = ctx.host;
            capture_webdav_fields_into(ctx, next_host);
            if (next_host.webdav_url.empty() || next_host.sync_passphrase.empty()) {
                auto msg = tr(en, "需填写地址与口令", "URL & passphrase required");
                g.set_sync_status_ok(false); g.set_sync_status(slint::SharedString(msg));
                push_toast(ctx.ui, msg, "error");
                return;
            }
            if (auto v = desktop::validate_webdav_url(next_host.webdav_url); !v) {
                g.set_sync_status_ok(false); g.set_sync_status(slint::SharedString(v.error()));
                push_toast(ctx.ui, v.error(), "error");
                return;
            }
            std::string host_err;
            if (!commit_host_mutation(ctx, std::move(next_host), &host_err)) {
                g.set_sync_status_ok(false); g.set_sync_status(slint::SharedString(host_err));
                return;
            }
            g.set_sync_busy(true);
            g.set_sync_conflict_active(false);
            desktop::WebDavConfig dav{ctx.host.webdav_url, ctx.host.webdav_username, ctx.host.webdav_password,
                                      ctx.host.webdav_last_etag, ctx.host.webdav_last_revision};
            std::string pass = ctx.host.sync_passphrase;
            std::int64_t local_rev = ctx.doc.revision;
            auto const data_dir = ctx.paths.data_dir;
            auto const secrets_dir = ctx.secrets_dir.empty() ? ctx.paths.secrets_dir() : ctx.secrets_dir;
            auto backups_dir = data_dir / "backups";
            bool posted = ctx.worker.post([&ctx, dav = std::move(dav), pass = std::move(pass), local_rev,
                                           data_dir, secrets_dir, backups_dir = std::move(backups_dir), force_pull, en]() mutable {
                auto pulled = desktop::webdav_pull_envelope(dav, {}, {}, local_rev, force_pull);
                if (pulled.status != desktop::WebDavSyncStatus::ok) {
                    for (volatile char& ch : pass) ch = '\0';
                    pass.clear();
                    on_ui_thread(ctx.weak_ui, [pulled = std::move(pulled), en](auto& s) {
                        auto const& st = s->template global<nexus_ui::WorkspaceState>();
                        st.set_sync_busy(false);
                        if (pulled.status == desktop::WebDavSyncStatus::conflict) {
                            auto detail = std::format("{} (rev {})", tr(en, "本地修改冲突", "Local conflict"), pulled.remote_revision);
                            st.set_sync_conflict_active(true); st.set_sync_conflict_detail(slint::SharedString(detail));
                            st.set_sync_status_ok(false); st.set_sync_status(slint::SharedString(pulled.message));
                            push_toast(*s, detail, "warn");
                        } else {
                            st.set_sync_status_ok(false); st.set_sync_status(slint::SharedString(pulled.message));
                            push_toast(*s, pulled.message, "error");
                        }
                    });
                    return;
                }
                auto opened = desktop::open_sync_via_core(ctx.supervisor.binary_path(), pulled.envelope_json, pass, secrets_dir);
                for (volatile char& ch : pass) ch = '\0';
                pass.clear();
                on_ui_thread(ctx.weak_ui, [&ctx, pulled = std::move(pulled), opened = std::move(opened),
                                           data_dir, backups_dir = std::move(backups_dir), en](auto&) mutable {
                    auto apply_pull = [&ctx, weak = ctx.weak_ui, pulled = std::move(pulled), opened = std::move(opened),
                                       data_dir, backups_dir = std::move(backups_dir), en]() mutable {
                        auto strong = weak.lock();
                        if (!strong) return;
                        auto& s = **strong;
                        auto const& st = s.template global<nexus_ui::WorkspaceState>();
                        st.set_sync_busy(false);
                        if (!opened.ok || opened.workspace_json.empty()) {
                            auto err = opened.errors.empty() ? tr(en, "解密失败", "Decrypt failed") : opened.errors.front();
                            st.set_sync_status_ok(false); st.set_sync_status(slint::SharedString(err));
                            push_toast(s, err, "error");
                            return;
                        }
                        auto parsed = desktop::workspace_from_json(opened.workspace_json);
                        if (!parsed) {
                            st.set_sync_status_ok(false); st.set_sync_status(slint::SharedString(parsed.error()));
                            push_toast(s, parsed.error(), "error");
                            return;
                        }
                        if (!ctx.doc.outbounds.empty()) {
                            auto ws_tmp = make_temp_compose_workspace(data_dir, ctx.doc);
                            bool backed_up = ws_tmp.ok && !desktop::backup_workspace_file_0600(ws_tmp.path, backups_dir, 5).empty();
                            ws_tmp.wipe_and_remove();
                            if (!backed_up) {
                                auto err = tr(en, "本地备份失败", "Backup failed");
                                st.set_sync_status_ok(false); st.set_sync_status(slint::SharedString(err));
                                push_toast(s, err, "error");
                                return;
                            }
                        }
                        auto next_doc = std::move(*parsed);
                        desktop::ensure_workspace_v2_invariants(next_doc);
                        auto next_tel = ctx.telemetry;
                        std::unordered_set<std::string> live;
                        for (auto const& o : next_doc.outbounds) live.insert(o.id);
                        (void)desktop::prune_telemetry_entries(next_tel, live);
                        auto next_host_after = ctx.host;
                        next_host_after.webdav_last_etag = pulled.remote_etag;
                        next_host_after.webdav_last_revision = next_doc.revision;
                        std::string perr;
                        if (!try_commit_pull_state(ctx.db, ctx.secrets_dir, ctx.doc, ctx.host, ctx.telemetry,
                                                   std::move(next_doc), std::move(next_host_after), std::move(next_tel),
                                                   &perr, &ctx.host_transition_busy)) {
                            auto msg = storage_error_text(ctx, ctx.db ? perr : ctx.db_open_error);
                            st.set_sync_status_ok(false); st.set_sync_status(slint::SharedString(msg));
                            s.set_diagnostic_ok(false); s.set_diagnostic_message(slint::SharedString(msg));
                            push_toast(s, msg, "error");
                            return;
                        }
                        sync_workspace_to_ui(ctx);
                        if (ctx.sync_tray) ctx.sync_tray();
                        auto msg = std::format("{} (v{})", tr(en, "已拉取", "Pulled"), ctx.doc.revision);
                        st.set_sync_status_ok(true); st.set_sync_status(slint::SharedString(msg));
                        st.set_sync_conflict_active(false);
                        push_toast(s, msg, "success");
                        recompose_active_workspace(ctx);
                    };
                    if (ctx.host_transition_busy.load(std::memory_order_acquire)) {
                        ctx.deferred_host_commits.push_back(std::move(apply_pull));
                    } else {
                        apply_pull();
                    }
                });
            });
            if (!posted) g.set_sync_busy(false);
        });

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
                auto res = desktop::run_udp_probe_via_core(ctx.supervisor.binary_path(), kind, "", socks5, 3000, 2);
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
