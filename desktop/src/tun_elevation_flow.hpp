// End-to-end Workspace v2 TUN elevation, core start/stop, and rollback orchestration.
#pragma once

#include "tun_grant_callbacks.hpp"

namespace desktop_ui_helpers {
    inline auto probe_tun_privilege_async(
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui,
        desktop::AsyncWorker& worker,
        std::filesystem::path binary_path) -> void {
        worker.post([weak_ui = std::move(weak_ui), binary_path = std::move(binary_path)]() mutable {
            auto probe = desktop::probe_tun_privilege(binary_path);
            on_ui_thread(weak_ui, [probe = std::move(probe)](auto& s) { apply_tun_probe_to_ui(*s, probe); });
        });
    }

    inline auto toggle_core_async(
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui,
        desktop::AsyncWorker& worker,
        desktop::CoreSupervisor& supervisor,
        desktop::SystemProxyController& sys_proxy,
        desktop::HttpControlClient& http_ctrl,
        std::function<void()> on_tray_sync,
        std::vector<desktop::OutboundGroupSnapshot>& cached_groups,
        std::unordered_set<std::string> const& pinned_members,
        MemberModelPipeline& member_models,
        RateTracker& rate_tracker,
        std::optional<std::chrono::steady_clock::time_point>& core_started_at,
        std::atomic<bool>& metrics_in_flight,
        std::atomic<bool>& core_toggling,
        std::filesystem::path const& data_dir,
        std::filesystem::path const& log_dir,
        std::filesystem::path const& config_path,
        std::string composed_text,
        bool prefer_persistent_tun,
        bool en,
        std::optional<std::pair<std::string, std::uint16_t>> sys_proxy_rebind = std::nullopt) -> void {
        auto busy_guard = std::make_shared<ScopedBusyGuards>(&core_toggling);
        bool posted = worker.post([&, weak_ui, busy_guard, data_dir, log_dir, config_path, en, prefer_persistent_tun,
                                   on_tray_sync = std::move(on_tray_sync),
                                   composed_text = std::move(composed_text),
                                   sys_proxy_rebind = std::move(sys_proxy_rebind)]() mutable {
            bool running = false, cancelled = false;
            std::optional<desktop::TunPrivilegeProbe> refreshed_probe;
            std::string summary, diag_err;
            try {
            if (supervisor.running()) {
                (void)sys_proxy.restore();
                supervisor.stop();
                diag_err = supervisor.last_error();
                summary = diag_err.empty() ? tr(en, "已断开", "Disconnected")
                                           : (tr(en, "停止警告: ", "Stop warning: ") + diag_err);
            } else {
                auto prep = prepare_config_before_start(data_dir, config_path, supervisor, std::move(composed_text), en);
                if (!prep.ok) {
                    diag_err = prep.error_message;
                    summary = tr(en, "配置无效: ", "Config invalid: ") + diag_err;
                } else {
                    http_ctrl.set_endpoint(prep.control.http_host, prep.control.http_port);
                    http_ctrl.set_bearer_token(prep.control.bearer_token);
                    desktop::CoreStartOptions start_opts{.data_dir = data_dir, .log_dir = log_dir};
                    bool elev_ok = true;
                    if (config_has_tun_inbound(prep.composed_text)) {
                        desktop::TunPrivilegeProbe p{};
                        auto elev = resolve_tun_elevation_for_start(
                            supervisor.binary_path(), config_path, data_dir, prefer_persistent_tun, en, start_opts, p);
                        start_opts.data_dir = data_dir;
                        start_opts.log_dir = log_dir;
                        refreshed_probe = std::move(p);
                        if (!elev.ok) {
                            elev_ok = false;
                            cancelled = elev.cancelled;
                            diag_err = elev.message;
                            summary = elev.cancelled ? elev.message : (tr(en, "TUN 授权失败: ", "TUN auth failed: ") + elev.message);
                        }
                    }
                    if (elev_ok) {
                        if (supervisor.start(config_path, start_opts)) {
                            running = true;
                            if (sys_proxy_rebind) (void)sys_proxy.enable(sys_proxy_rebind->first, sys_proxy_rebind->second);
                            summary = start_opts.elevate_session ? tr(en, "已连接 (TUN)", "Connected (TUN)")
                                    : start_opts.use_persistent_helper ? tr(en, "已连接 (TUN)", "Connected (TUN)")
                                                                       : tr(en, "已连接", "Connected");
                        } else {
                            cancelled = supervisor.last_start_cancelled();
                            diag_err = supervisor.last_error();
                            summary = cancelled ? tr(en, "已取消授权", "Auth cancelled")
                                : (diag_err.empty() ? tr(en, "启动失败", "Start failed")
                                                    : (tr(en, "启动失败: ", "Start failed: ") + diag_err));
                        }
                    }
                }
            }
            } catch (std::exception const& e) {
                running = supervisor.running();
                diag_err = e.what();
                summary = tr(en, "操作异常: ", "Operation error: ") + diag_err;
            } catch (...) {
                running = supervisor.running();
                diag_err = tr(en, "操作异常", "Operation error");
                summary = diag_err;
            }
            slint::invoke_from_event_loop([&, weak_ui, busy_guard, running, cancelled, on_tray_sync = std::move(on_tray_sync),
                                           refreshed_probe = std::move(refreshed_probe),
                                           summary = std::move(summary), diag_err = std::move(diag_err)]() mutable {
                if (auto strong = weak_ui.lock()) {
                    auto& s = **strong;
                    if (refreshed_probe) apply_tun_probe_to_ui(s, *refreshed_probe);
                    s.set_core_running(running);
                    s.set_diagnostic_ok(diag_err.empty() || cancelled);
                    s.set_diagnostic_message(slint::SharedString(cancelled ? "" : diag_err));
                    s.set_core_error_message(slint::SharedString((!running && !cancelled && !diag_err.empty()) ? diag_err : ""));
                    if (running) {
                        core_started_at = std::chrono::steady_clock::now();
                        rate_tracker.reset();
                        s.set_core_uptime(slint::SharedString("00:00:00"));
                        poll_telemetry_async(weak_ui, worker, http_ctrl, cached_groups, pinned_members, member_models, rate_tracker,
                                             metrics_in_flight, true, on_tray_sync);
                    } else {
                        core_started_at.reset();
                        rate_tracker.reset();
                        s.set_system_proxy_enabled(false);
                        clear_telemetry_ui(s);
                    }
                    s.set_core_toggling(false);
                    push_toast(s, summary, cancelled ? "warn" : !diag_err.empty() ? "error" : running ? "success" : "info");
                    if (on_tray_sync) on_tray_sync();
                }
                busy_guard->release();
            });
        });
        if (!posted) {
            busy_guard->release();
            on_ui_thread(weak_ui, [](auto& s) { s->set_core_toggling(false); });
        }
    }

    inline auto bind_tun_callbacks(WorkspaceUiContext& ws_ctx, std::function<void()> persist_prefs) -> void {
        probe_tun_privilege_async(ws_ctx.weak_ui, ws_ctx.worker, ws_ctx.supervisor.binary_path());

        ws_ctx.ui.on_tray_prefs_changed([&ws_ctx, persist_prefs = std::move(persist_prefs)] {
            if (persist_prefs) persist_prefs();
            if (ws_ctx.sync_tray) ws_ctx.sync_tray();
        });

        ws_ctx.ui.on_toggle_tun([&ws_ctx](bool on) {
            if (!require_writable_db(ws_ctx)) {
                ws_ctx.ui.set_tun_enabled(!on);
                return;
            }
            if (ws_ctx.ui.global<nexus_ui::WorkspaceState>().get_sync_busy()) {
                ws_ctx.ui.set_tun_enabled(!on);
                bool const en_busy = is_en_ui(ws_ctx.ui);
                push_toast(ws_ctx.ui, tr(en_busy, "同步进行中，请稍候", "Sync in progress; retry shortly"), "warn");
                return;
            }
            if (ws_ctx.lifecycle_busy.exchange(true, std::memory_order_acq_rel)) {
                ws_ctx.ui.set_tun_enabled(!on);
                return;
            }
            ws_ctx.host_transition_busy.store(true, std::memory_order_release);
            auto busy_guard = std::make_shared<ScopedBusyGuards>(&ws_ctx.lifecycle_busy, &ws_ctx.host_transition_busy);
            bool const en = is_en_ui(ws_ctx.ui);
            bool const prefer_persistent = ws_ctx.ui.get_tun_elevate_persistent();
            if (ensure_workspace_ready(ws_ctx.doc, ws_ctx.telemetry)) (void)persist_workspace_db(ws_ctx);
            auto prev_host = ws_ctx.host;
            auto next_host = ws_ctx.host;
            desktop::reconcile_tun_inbound(next_host, on);
            auto notices = desktop::normalize_desktop_host_config(next_host, en);
            auto doc_snap = ws_ctx.doc;
            auto active_id = resolve_effective_active_target(ws_ctx);
            auto prev_secrets = ws_ctx.last_secret_files;
            auto const data_dir = ws_ctx.paths.data_dir;
            auto const log_dir = ws_ctx.paths.log_dir;
            ws_ctx.ui.set_tun_privilege_busy(true);
            ws_ctx.ui.set_core_toggling(true);

            bool posted = ws_ctx.worker.post([&ws_ctx, busy_guard, on, en, prefer_persistent, data_dir, log_dir,
                                              doc_snap = std::move(doc_snap), prev_host = std::move(prev_host),
                                              next_host = std::move(next_host),
                                              prev_secrets = std::move(prev_secrets), notices = std::move(notices),
                                              active_id = std::move(active_id)]() mutable {
                auto write_cfg_sv = [](std::filesystem::path const& p, std::string_view txt) {
                    return write_file_atomic(p, std::string(txt));
                };
                auto finish_err = [&](std::string msg, std::string tone, std::optional<desktop::TunPrivilegeProbe> probe = std::nullopt,
                                      std::optional<bool> core_running_override = std::nullopt) {
                    slint::invoke_from_event_loop([&ws_ctx, weak_ui = ws_ctx.weak_ui, busy_guard, on,
                                                   msg = std::move(msg), tone = std::move(tone),
                                                   probe = std::move(probe), core_running_override]() mutable {
                        if (auto strong = weak_ui.lock()) {
                            auto& s = *strong;
                            if (probe) apply_tun_probe_to_ui(*s, *probe);
                            sync_workspace_to_ui(ws_ctx);
                            s->set_tun_enabled(!on);
                            if (core_running_override) {
                                s->set_core_running(*core_running_override);
                                if (*core_running_override) {
                                    ws_ctx.core_started_at = std::chrono::steady_clock::now();
                                    ws_ctx.rate_tracker.reset();
                                    s->set_core_uptime(slint::SharedString("00:00:00"));
                                    s->set_core_error_message(slint::SharedString(""));
                                } else {
                                    ws_ctx.core_started_at.reset();
                                    ws_ctx.rate_tracker.reset();
                                    clear_telemetry_ui(*s);
                                    s->set_core_error_message(slint::SharedString(msg));
                                }
                            }
                            s->set_diagnostic_ok(tone == "warn" || tone == "info");
                            s->set_diagnostic_message(slint::SharedString(msg));
                            s->set_tun_privilege_busy(false);
                            s->set_core_toggling(false);
                            push_toast(*s, msg, tone);
                            if (ws_ctx.sync_tray) ws_ctx.sync_tray();
                            busy_guard->release();
                            release_host_transition(ws_ctx);
                        } else {
                            busy_guard->release();
                        }
                    });
                };

                TunTransitionPhase phase{};
                std::string prev_cfg;
                desktop::CoreStartOptions prev_core_opts{.data_dir = data_dir, .log_dir = log_dir};
                auto restart_prev = [&] { return ws_ctx.supervisor.start(ws_ctx.config_path, prev_core_opts); };
                auto restore_prev_ctrl = [&] {
                    if (!prev_cfg.empty()) {
                        auto ctl = parse_control_config(prev_cfg, data_dir);
                        ws_ctx.http_ctrl.set_endpoint(ctl.http_host, ctl.http_port);
                        ws_ctx.http_ctrl.set_bearer_token(ctl.bearer_token);
                    }
                };
                try {
                auto composed_exp = compose_workspace_v2(
                    data_dir, ws_ctx.supervisor.binary_path(), ws_ctx.secrets_dir, doc_snap, next_host, active_id, prev_secrets, en);
                if (!composed_exp) { finish_err(composed_exp.error(), "error"); return; }
                auto composed = std::move(*composed_exp);
                auto val = validate_draft_config(data_dir, ws_ctx.supervisor, composed.kdl, en);
                if (!val.ok) { finish_err(tr(en, "TUN 配置无效: ", "TUN config invalid: ") + val.message, "error"); return; }
                prev_cfg = read_file_text(ws_ctx.config_path);

                if (on) {
                    desktop::CoreStartOptions start_opts{.data_dir = data_dir, .log_dir = log_dir};
                    desktop::TunPrivilegeProbe probe{};
                    auto elev = resolve_tun_elevation_for_start(
                        ws_ctx.supervisor.binary_path(), ws_ctx.config_path, data_dir, prefer_persistent, en, start_opts, probe);
                    start_opts.data_dir = data_dir;
                    start_opts.log_dir = log_dir;
                    if (!elev.ok) { finish_err(elev.message, elev.cancelled ? "warn" : "error", probe); return; }
                    if (!ws_ctx.db || !desktop::save_host_config_to_db(*ws_ctx.db, ws_ctx.secrets_dir, next_host)) {
                        finish_err(tr(en, "保存网络配置失败", "Failed to save network config"), "error", probe);
                        return;
                    }
                    phase.host_persisted = true;
                    if (!write_file_atomic(ws_ctx.config_path, composed.kdl)) {
                        auto msg = tr(en, "保存配置失败", "Save failed");
                        auto rec = rollback_tun_on_exception(
                            phase, ws_ctx.db, ws_ctx.secrets_dir, prev_host, ws_ctx.config_path, prev_cfg, write_cfg_sv, restart_prev);
                        append_tun_recovery_notice(msg, rec, en);
                        finish_err(std::move(msg), "error", probe);
                        return;
                    }
                    phase.config_written = true;
                    bool const was_running = ws_ctx.supervisor.running();
                    if (was_running) {
                        prev_core_opts.elevate_session = ws_ctx.supervisor.elevated_session();
                        prev_core_opts.use_persistent_helper = ws_ctx.supervisor.using_persistent_helper();
                        phase.core_stopped = true;
                        ws_ctx.supervisor.stop();
                        if (!ws_ctx.supervisor.start(ws_ctx.config_path, start_opts)) {
                            bool const cancelled = ws_ctx.supervisor.last_start_cancelled();
                            auto reason = cancelled ? tr(en, "已取消授权", "Auth cancelled")
                                : (tr(en, "TUN 启动失败: ", "TUN start failed: ") + ws_ctx.supervisor.last_error());
                            auto rec = rollback_tun_on_exception(
                                phase, ws_ctx.db, ws_ctx.secrets_dir, prev_host, ws_ctx.config_path, prev_cfg, write_cfg_sv, restart_prev);
                            append_tun_recovery_notice(reason, rec, en);
                            if (rec.core_recovered) restore_prev_ctrl();
                            bool const rb_ok = rec.core_recovered && rec.rollback.host_restored && rec.rollback.config_restored;
                            finish_err(std::move(reason), (cancelled && rb_ok) ? "warn" : "error", probe, rec.core_recovered);
                            return;
                        }
                        phase.core_stopped = false;
                        auto next_ctl = parse_control_config(composed.kdl, data_dir);
                        ws_ctx.http_ctrl.set_endpoint(next_ctl.http_host, next_ctl.http_port);
                        ws_ctx.http_ctrl.set_bearer_token(next_ctl.bearer_token);
                    }
                    auto ok_msg = was_running ? tr(en, "TUN 已启用", "TUN enabled") : tr(en, "TUN 已保存", "TUN saved");
                    slint::invoke_from_event_loop([&ws_ctx, weak_ui = ws_ctx.weak_ui, busy_guard, composed = std::move(composed),
                                                   next_host = std::move(next_host), notices = std::move(notices),
                                                   probe, was_running, ok_msg = std::move(ok_msg)]() mutable {
                        if (auto strong = weak_ui.lock()) {
                            auto& s = *strong;
                            ws_ctx.host = std::move(next_host);
                            ws_ctx.running_selector_tag = composed.selector_tag;
                            ws_ctx.running_selector_members = std::move(composed.selector_members);
                            ws_ctx.last_secret_files = std::move(composed.secret_files);
                            apply_tun_probe_to_ui(*s, probe);
                            sync_workspace_to_ui(ws_ctx);
                            sync_system_proxy_with_inbounds(ws_ctx, is_en_ui(*s));
                            s->template global<nexus_ui::WorkspaceState>().set_host_notice(
                                slint::SharedString(notices.empty() ? "" : notices.front()));
                            if (was_running) {
                                s->set_core_running(true);
                                s->set_core_error_message(slint::SharedString(""));
                                ws_ctx.core_started_at = std::chrono::steady_clock::now();
                                ws_ctx.rate_tracker.reset();
                                s->set_core_uptime(slint::SharedString("00:00:00"));
                            }
                            s->set_diagnostic_ok(true); s->set_diagnostic_message(slint::SharedString(ok_msg));
                            push_toast(*s, ok_msg, "success");
                            s->set_tun_privilege_busy(false); s->set_core_toggling(false);
                            if (ws_ctx.sync_tray) ws_ctx.sync_tray();
                            busy_guard->release();
                            release_host_transition(ws_ctx);
                        } else {
                            busy_guard->release();
                        }
                    });
                    return;
                }

                // Disabling TUN: persist host config to SQLite BEFORE writing runtime KDL & restarting/reloading Core.
                if (!ws_ctx.db || !desktop::save_host_config_to_db(*ws_ctx.db, ws_ctx.secrets_dir, next_host)) {
                    finish_err(tr(en, "保存网络配置失败", "Failed to save network config"), "error");
                    return;
                }
                phase.host_persisted = true;
                if (!write_file_atomic(ws_ctx.config_path, composed.kdl)) {
                    auto msg = tr(en, "保存配置失败", "Save failed");
                    auto rec = rollback_tun_on_exception(
                        phase, ws_ctx.db, ws_ctx.secrets_dir, prev_host, ws_ctx.config_path, prev_cfg, write_cfg_sv, restart_prev);
                    append_tun_recovery_notice(msg, rec, en);
                    finish_err(std::move(msg), "error");
                    return;
                }
                phase.config_written = true;
                bool running_after = ws_ctx.supervisor.running();
                bool op_ok = true, restarted = false;
                std::optional<desktop::ReloadResult> reload_res;
                std::string ok_msg;
                if (running_after) {
                    if (ws_ctx.supervisor.elevated_session() || ws_ctx.supervisor.using_persistent_helper()) {
                        prev_core_opts.elevate_session = ws_ctx.supervisor.elevated_session();
                        prev_core_opts.use_persistent_helper = ws_ctx.supervisor.using_persistent_helper();
                        restarted = true;
                        phase.core_stopped = true;
                        ws_ctx.supervisor.stop();
                        desktop::CoreStartOptions rec_opts{.data_dir = data_dir, .log_dir = log_dir};
                        running_after = ws_ctx.supervisor.start(ws_ctx.config_path, rec_opts);
                        op_ok = running_after;
                        if (running_after) phase.core_stopped = false;
                        ok_msg = running_after ? tr(en, "TUN 已关闭", "TUN disabled")
                            : (tr(en, "重启失败: ", "Restart failed: ") + ws_ctx.supervisor.last_error());
                    } else {
                        auto hr = ws_ctx.http_ctrl.reload();
                        auto rr = desktop::parse_reload_json(hr.body, hr.status_code);
                        op_ok = rr.ok || rr.restart_required;
                        ok_msg = rr.restart_required ? tr(en, "需重启生效", "Restart required")
                            : rr.state == "pending" ? tr(en, "等待重载", "Reload pending")
                            : rr.ok ? tr(en, "TUN 已关闭", "TUN disabled")
                            : (tr(en, "重载失败: ", "Reload failed: ")
                               + (rr.error.empty() ? sanitize_http_error(hr.status_code, hr.body, en) : rr.error));
                        reload_res = std::move(rr);
                    }
                    if (!op_ok) {
                        // P4A-M6: Roll back host + KDL and restart previous elevated/helper Core if stopped.
                        auto rec = rollback_tun_on_exception(
                            phase, ws_ctx.db, ws_ctx.secrets_dir, prev_host, ws_ctx.config_path, prev_cfg, write_cfg_sv, restart_prev);
                        append_tun_recovery_notice(ok_msg, rec, en);
                        if (rec.core_recovered) restore_prev_ctrl();
                        auto probe = desktop::probe_tun_privilege(ws_ctx.supervisor.binary_path());
                        finish_err(std::move(ok_msg), "error", probe,
                                   restarted ? std::optional<bool>(rec.core_recovered) : std::nullopt);
                        return;
                    }
                    if (!reload_res || !reload_res->restart_required) {
                        auto next_ctl = parse_control_config(composed.kdl, data_dir);
                        ws_ctx.http_ctrl.set_endpoint(next_ctl.http_host, next_ctl.http_port);
                        ws_ctx.http_ctrl.set_bearer_token(next_ctl.bearer_token);
                    }
                } else {
                    ok_msg = tr(en, "TUN 已关闭", "TUN disabled");
                }
                auto probe = desktop::probe_tun_privilege(ws_ctx.supervisor.binary_path());
                slint::invoke_from_event_loop([&ws_ctx, weak_ui = ws_ctx.weak_ui, busy_guard, composed = std::move(composed),
                                               next_host = std::move(next_host), notices = std::move(notices), probe,
                                               running_after, op_ok, restarted, reload_res = std::move(reload_res),
                                               ok_msg = std::move(ok_msg)]() mutable {
                    if (auto strong = weak_ui.lock()) {
                        auto& s = *strong;
                        ws_ctx.host = std::move(next_host);
                        ws_ctx.running_selector_tag = composed.selector_tag;
                        ws_ctx.running_selector_members = std::move(composed.selector_members);
                        ws_ctx.last_secret_files = std::move(composed.secret_files);
                        apply_tun_probe_to_ui(*s, probe);
                        sync_workspace_to_ui(ws_ctx);
                        sync_system_proxy_with_inbounds(ws_ctx, is_en_ui(*s));
                        s->template global<nexus_ui::WorkspaceState>().set_host_notice(
                            slint::SharedString(notices.empty() ? "" : notices.front()));
                        s->set_core_running(running_after);
                        if (reload_res) apply_reload_status_to_ui(*s, *reload_res);
                        if (restarted) {
                            if (running_after) {
                                clear_runtime_health_ui(*s);
                                s->set_core_error_message(slint::SharedString(""));
                                ws_ctx.core_started_at = std::chrono::steady_clock::now();
                                ws_ctx.rate_tracker.reset();
                                s->set_core_uptime(slint::SharedString("00:00:00"));
                            } else {
                                ws_ctx.core_started_at.reset();
                                ws_ctx.rate_tracker.reset();
                                clear_telemetry_ui(*s);
                                s->set_core_error_message(slint::SharedString(ok_msg));
                            }
                        }
                        bool const need_rst = reload_res && reload_res->restart_required;
                        s->set_diagnostic_ok(op_ok); s->set_diagnostic_message(slint::SharedString(ok_msg));
                        push_toast(*s, ok_msg, need_rst ? "warn" : op_ok ? "info" : "error");
                        s->set_tun_privilege_busy(false); s->set_core_toggling(false);
                        if (ws_ctx.sync_tray) ws_ctx.sync_tray();
                        busy_guard->release();
                        release_host_transition(ws_ctx);
                    } else {
                        busy_guard->release();
                    }
                });
                } catch (std::exception const& e) {
                    auto msg = tr(en, "TUN 切换异常: ", "TUN transition error: ") + std::string(e.what());
                    auto rec = rollback_tun_on_exception(
                        phase, ws_ctx.db, ws_ctx.secrets_dir, prev_host, ws_ctx.config_path, prev_cfg, write_cfg_sv, restart_prev);
                    append_tun_recovery_notice(msg, rec, en);
                    if (rec.core_recovered) restore_prev_ctrl();
                    finish_err(std::move(msg), "error", std::nullopt,
                               phase.core_stopped ? std::optional<bool>(rec.core_recovered) : std::nullopt);
                } catch (...) {
                    auto msg = tr(en, "TUN 切换异常", "TUN transition error");
                    auto rec = rollback_tun_on_exception(
                        phase, ws_ctx.db, ws_ctx.secrets_dir, prev_host, ws_ctx.config_path, prev_cfg, write_cfg_sv, restart_prev);
                    append_tun_recovery_notice(msg, rec, en);
                    if (rec.core_recovered) restore_prev_ctrl();
                    finish_err(std::move(msg), "error", std::nullopt,
                               phase.core_stopped ? std::optional<bool>(rec.core_recovered) : std::nullopt);
                }
            });
            if (!posted) {
                ws_ctx.ui.set_tun_enabled(!on);
                ws_ctx.ui.set_tun_privilege_busy(false);
                ws_ctx.ui.set_core_toggling(false);
                busy_guard->release();
                release_host_transition(ws_ctx);
            }
        });

        bind_tun_grant_callbacks(ws_ctx);
    }
}
