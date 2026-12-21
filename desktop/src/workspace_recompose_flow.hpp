// Workspace v2 runtime composition via Core (canonical HostConfig.inbounds[], zero overlay hack),
// live TUN elevation/reload, Routing Scheme mode reset + 1ms reload, and Core start/stop toggle hook.
#pragma once

namespace desktop_ui_helpers {
    inline auto resolve_effective_active_target(WorkspaceUiContext const& ctx) -> std::string {
        return active_proxy_selected_id(ctx.doc);
    }

    inline auto persist_workspace_and_host(WorkspaceUiContext& ctx, bool en) -> std::vector<std::string> {
        if (ctx.host_transition_busy.load(std::memory_order_acquire)) {
            if (ctx.db) (void)persist_workspace_db(ctx);
            return {};
        }
        auto notices = desktop::normalize_desktop_host_config(ctx.host, en);
        if (ctx.db) {
            (void)persist_workspace_db(ctx);
            (void)persist_host_db(ctx);
        }
        return notices;
    }

    // Pure Core Workspace v2 composer (supports both managed Workspace v2 and Settings->Advanced Raw Config).
    inline auto compose_workspace_v2(
        std::filesystem::path const& data_dir,
        std::filesystem::path const& binary_path,
        std::filesystem::path const& secrets_dir,
        desktop::WorkspaceDocument const& doc_snap,
        desktop::DesktopHostConfig const& host_snap,
        std::string_view active_id,
        std::span<std::string const> previous_secrets,
        bool en) -> std::expected<desktop::WorkspaceComposeResult, std::string> {
        auto ws_tmp = make_temp_compose_workspace(data_dir, doc_snap);
        auto host_tmp = make_temp_compose_host(data_dir, host_snap);
        if (!ws_tmp.ok || !host_tmp.ok) {
            ws_tmp.wipe_and_remove();
            host_tmp.wipe_and_remove();
            return std::unexpected(tr(en, "准备运行配置失败", "Failed to prepare inputs"));
        }

        desktop::WorkspaceComposeResult composed{};
        if (desktop::is_raw_config_mode(doc_snap)) {
            auto const* raw = desktop::active_raw_config(doc_snap);
            if (!raw || raw->kdl.empty()) {
                ws_tmp.wipe_and_remove();
                host_tmp.wipe_and_remove();
                return std::unexpected(tr(en, "原始配置为空", "Raw config empty"));
            }
            ScopedTempFile raw_tmp{};
            if (raw_tmp.create_private_exclusive(next_temp_runtime_path(data_dir, "compose-raw", ".kdl"), raw->kdl)) {
                composed = desktop::compose_raw_kdl_override_via_core(
                    binary_path, raw_tmp.path, host_tmp.path, secrets_dir, ws_tmp.path,
                    raw->untrusted, raw->override_dns, {});
            }
            raw_tmp.wipe_and_remove();
        } else {
            composed = desktop::compose_workspace_via_core(
                binary_path, ws_tmp.path, host_tmp.path, secrets_dir, active_id, {},
                !previous_secrets.empty(), previous_secrets);
        }
        ws_tmp.wipe_and_remove();
        host_tmp.wipe_and_remove();
        if (!composed.ok || composed.kdl.empty()) {
            return std::unexpected(composed.errors.empty()
                ? tr(en, "生成运行配置失败", "Compose failed")
                : composed.errors.front());
        }
        return composed;
    }

    inline auto sync_system_proxy_with_inbounds(WorkspaceUiContext& ctx, bool en) -> void {
        if (!ctx.sys_proxy || !ctx.ui.get_system_proxy_enabled()) return;
        auto endpoint = desktop::select_system_proxy_endpoint(read_inbounds_from_ui(ctx.ui));
        if (!endpoint) {
            ctx.ui.set_system_proxy_enabled(false);
            push_toast(ctx.ui, tr(en, "已恢复系统代理", "System proxy restored"), "info");
            if (ctx.sync_tray) ctx.sync_tray();
            ctx.worker.post([sp = ctx.sys_proxy] { (void)sp->restore(); });
            return;
        }
        ctx.worker.post([&ctx, sp = ctx.sys_proxy, ep = *endpoint] {
            bool ok = sp->enable(ep.first, ep.second);
            on_ui_thread(ctx.weak_ui, [&ctx, ok](auto& s) {
                s->set_system_proxy_enabled(ok);
                if (ctx.sync_tray) ctx.sync_tray();
            });
        });
    }

    inline auto recompose_active_workspace(
        WorkspaceUiContext& ctx,
        std::string target_id = {},
        bool reset_mode_rule = false) -> void {
        bool const en = is_en_ui(ctx.ui);
        if (ctx.host_transition_busy.load(std::memory_order_acquire)) {
            if (ctx.db) (void)persist_workspace_db(ctx);
            ctx.deferred_recompose.schedule(std::move(target_id), reset_mode_rule);
            ctx.run_deferred_recompose = [&ctx](std::string id, bool reset) {
                recompose_active_workspace(ctx, std::move(id), reset);
            };
            ctx.ui.set_diagnostic_message(slint::SharedString(
                tr(en, "等待 TUN 切换完成后应用配置…", "Waiting for TUN transition…")));
            return;
        }
        bool const prefer_persistent = ctx.ui.get_tun_elevate_persistent();
        if (target_id.empty()) target_id = resolve_effective_active_target(ctx);
        (void)persist_workspace_and_host(ctx, en);
        auto doc_snap = ctx.doc;
        auto host_snap = ctx.host;
        auto prev_secrets = ctx.last_secret_files;
        auto const data_dir = ctx.paths.data_dir;
        auto const log_dir = ctx.paths.log_dir;
        ctx.ui.set_diagnostic_message(slint::SharedString(tr(en, "正在应用配置…", "Applying config…")));

        ctx.worker.post([&ctx, doc_snap = std::move(doc_snap), host_snap = std::move(host_snap),
                         id = std::move(target_id), prev_secrets = std::move(prev_secrets),
                         data_dir, log_dir, prefer_persistent, reset_mode_rule, en]() mutable {
            auto fail_compose = [&](std::string err) {
                on_ui_thread(ctx.weak_ui, [&ctx, err = std::move(err)](auto& s) {
                    s->set_diagnostic_ok(false);
                    s->set_diagnostic_message(slint::SharedString(err));
                    push_toast(*s, err, "error");
                    if (ctx.sync_tray) ctx.sync_tray();
                });
            };
            try {
            auto composed_exp = compose_workspace_v2(
                data_dir, ctx.supervisor.binary_path(), ctx.secrets_dir, doc_snap, host_snap, id, prev_secrets, en);
            if (!composed_exp) { fail_compose(composed_exp.error()); return; }
            auto composed = std::move(*composed_exp);
            auto val = validate_draft_config(data_dir, ctx.supervisor, composed.kdl, en);
            if (!val.ok) {
                fail_compose(tr(en, "配置无效: ", "Config invalid: ") + val.message);
                return;
            }

            bool const was_running = ctx.supervisor.running();
            auto const prev_cfg = read_file_text(ctx.config_path);
            bool const prev_tun = config_has_tun_inbound(prev_cfg);
            bool const next_tun = config_has_tun_inbound(composed.kdl);

            if (was_running && prev_tun != next_tun) {
                if (ctx.lifecycle_busy.exchange(true, std::memory_order_acq_rel)) {
                    auto msg = tr(en, "操作进行中", "Busy");
                    on_ui_thread(ctx.weak_ui, [msg = std::move(msg)](auto& s) {
                        s->set_diagnostic_ok(false); s->set_diagnostic_message(slint::SharedString(msg));
                        push_toast(*s, msg, "warn");
                    });
                    return;
                }
                ScopedBusyGuards busy_guard(&ctx.lifecycle_busy);
                desktop::CoreStartOptions opts{};
                opts.data_dir = data_dir;
                opts.log_dir = log_dir;
                desktop::TunPrivilegeProbe probe{};
                if (next_tun) {
                    auto elev = resolve_tun_elevation_for_start(
                        ctx.supervisor.binary_path(), ctx.config_path, data_dir, prefer_persistent, en, opts, probe);
                    opts.data_dir = data_dir;
                    opts.log_dir = log_dir;
                    if (!elev.ok) {
                        busy_guard.release();
                        on_ui_thread(ctx.weak_ui, [probe, msg = std::move(elev.message), tone = elev.cancelled ? "warn" : "error"](auto& s) {
                            apply_tun_probe_to_ui(*s, probe);
                            s->set_diagnostic_ok(false); s->set_diagnostic_message(slint::SharedString(msg));
                            push_toast(*s, msg, tone);
                        });
                        return;
                    }
                }
                desktop::CoreStartOptions prev_opts{
                    .elevate_session = ctx.supervisor.elevated_session(),
                    .use_persistent_helper = ctx.supervisor.using_persistent_helper(),
                    .data_dir = data_dir,
                    .log_dir = log_dir,
                };
                bool wrote = write_file_atomic(ctx.config_path, composed.kdl);
                ctx.supervisor.stop();
                bool started = wrote && ctx.supervisor.start(ctx.config_path, opts);
                if (!started) {
                    if (!prev_cfg.empty()) (void)write_file_atomic(ctx.config_path, prev_cfg);
                    bool recovered = ctx.supervisor.start(ctx.config_path, prev_opts);
                    busy_guard.release();
                    auto err = tr(en, "重启失败，已回滚: ", "Restart failed; rolled back: ") + ctx.supervisor.last_error();
                    on_ui_thread(ctx.weak_ui, [&ctx, recovered, err = std::move(err)](auto& s) {
                        s->set_core_running(recovered);
                        if (!recovered) {
                            ctx.running_selector_members.clear();
                            s->set_core_error_message(slint::SharedString(err));
                        } else {
                            s->set_core_error_message(slint::SharedString(""));
                        }
                        s->set_diagnostic_ok(false); s->set_diagnostic_message(slint::SharedString(err));
                        push_toast(*s, err, "error");
                        if (ctx.sync_tray) ctx.sync_tray();
                    });
                    return;
                }
                auto next_ctl = parse_control_config(composed.kdl, data_dir);
                ctx.http_ctrl.set_endpoint(next_ctl.http_host, next_ctl.http_port);
                ctx.http_ctrl.set_bearer_token(next_ctl.bearer_token);
                busy_guard.release();
                auto ok_msg = next_tun ? tr(en, "TUN 已启用", "TUN enabled") : tr(en, "TUN 已关闭", "TUN disabled");
                on_ui_thread(ctx.weak_ui, [&ctx, composed = std::move(composed), ok_msg = std::move(ok_msg), next_tun](auto& s) mutable {
                    ctx.running_selector_tag = composed.selector_tag;
                    ctx.running_selector_members = std::move(composed.selector_members);
                    ctx.last_secret_files = std::move(composed.secret_files);
                    s->set_tun_enabled(next_tun);
                    s->set_core_running(true);
                    s->set_core_error_message(slint::SharedString(""));
                    clear_runtime_health_ui(*s);
                    ctx.core_started_at = std::chrono::steady_clock::now();
                    ctx.rate_tracker.reset();
                    s->set_diagnostic_ok(true);
                    s->set_diagnostic_message(slint::SharedString(ok_msg));
                    push_toast(*s, ok_msg, "success");
                    if (ctx.sync_tray) ctx.sync_tray();
                });
                return;
            }

            bool saved = write_file_atomic(ctx.config_path, composed.kdl);
            bool reload_ok = saved;
            desktop::ReloadResult reload_res{};
            std::string reload_err;
            if (saved) {
                if (was_running) {
                    if (reset_mode_rule) (void)ctx.http_ctrl.set_mode("rule", "");
                    auto hr = ctx.http_ctrl.reload();
                    reload_res = desktop::parse_reload_json(hr.body, hr.status_code);
                    reload_ok = reload_res.ok;
                    if (!reload_res.ok && !reload_res.restart_required) {
                        reload_err = reload_res.error.empty()
                            ? sanitize_http_error(hr.status_code, hr.body, en)
                            : reload_res.error;
                    }
                }
                if (!was_running || reload_ok) {
                    auto next_ctl = parse_control_config(composed.kdl, data_dir);
                    ctx.http_ctrl.set_endpoint(next_ctl.http_host, next_ctl.http_port);
                    ctx.http_ctrl.set_bearer_token(next_ctl.bearer_token);
                }
            }
            bool const need_restart = saved && was_running && reload_res.restart_required;
            auto reasons = format_restart_reasons(reload_res.restart_reasons);
            auto msg = !saved ? tr(en, "保存配置失败", "Save failed")
                : need_restart ? (reasons.empty() ? tr(en, "需重启生效", "Restart required") : (tr(en, "需重启生效: ", "Restart required: ") + reasons))
                : reload_res.state == "pending" ? tr(en, "已保存，等待重载", "Saved, reload pending")
                : (reload_ok ? (was_running ? tr(en, "已重载", "Reloaded") : tr(en, "已保存", "Saved"))
                             : (tr(en, "重载失败: ", "Reload failed: ") + reload_err));
            on_ui_thread(ctx.weak_ui, [&ctx, composed = std::move(composed), ok = saved && (reload_ok || need_restart),
                                       need_restart, was_running, reset_mode_rule, reload_res = std::move(reload_res),
                                       msg = std::move(msg), next_tun](auto& s) mutable {
                ctx.running_selector_tag = composed.selector_tag;
                ctx.running_selector_members = std::move(composed.selector_members);
                ctx.last_secret_files = std::move(composed.secret_files);
                if (reset_mode_rule) s->set_outbound_mode(slint::SharedString("rule"));
                if (was_running) apply_reload_status_to_ui(*s, reload_res);
                s->set_tun_enabled(next_tun);
                s->set_diagnostic_ok(ok);
                s->set_diagnostic_message(slint::SharedString(msg));
                push_toast(*s, msg, need_restart ? "warn" : ok ? "success" : "error");
                if (ctx.sync_tray) ctx.sync_tray();
            });
            } catch (std::exception const& e) {
                fail_compose(tr(en, "应用配置异常: ", "Apply config error: ") + std::string(e.what()));
            } catch (...) {
                fail_compose(tr(en, "应用配置异常", "Apply config error"));
            }
        });
    }

    template <typename ToggleFn>
    inline auto toggle_core_with_workspace(WorkspaceUiContext& ctx, ToggleFn&& run_toggle) -> void {
        if (ctx.lifecycle_busy.exchange(true, std::memory_order_acq_rel)) return;
        auto busy_guard = std::make_shared<ScopedBusyGuards>(&ctx.lifecycle_busy);
        bool const en = is_en_ui(ctx.ui);
        bool const prefer_persistent = ctx.ui.get_tun_elevate_persistent();
        ctx.ui.set_core_toggling(true);
        if (ctx.supervisor.running()) {
            ctx.running_selector_members.clear();
            busy_guard->dismiss();
            run_toggle(std::string{}, prefer_persistent, en);
            return;
        }
        if (ensure_workspace_ready(ctx.doc, ctx.telemetry)) {
            (void)persist_workspace_db(ctx);
            sync_workspace_to_ui(ctx);
        }
        auto active_id = resolve_effective_active_target(ctx);
        (void)persist_workspace_and_host(ctx, en);
        auto doc_snap = ctx.doc;
        auto host_snap = ctx.host;
        auto prev_secrets = ctx.last_secret_files;
        auto const data_dir = ctx.paths.data_dir;
        bool posted = ctx.worker.post([&ctx, busy_guard, run_toggle = std::forward<ToggleFn>(run_toggle),
                                       doc_snap = std::move(doc_snap), host_snap = std::move(host_snap),
                                       prev_secrets = std::move(prev_secrets), data_dir,
                                       active_id = std::move(active_id), prefer_persistent, en]() mutable {
            auto fail_toggle = [&](std::string err) {
                slint::invoke_from_event_loop([&ctx, weak_ui = ctx.weak_ui, busy_guard, err = std::move(err)]() mutable {
                    if (auto strong = weak_ui.lock()) {
                        auto& s = *strong;
                        s->set_core_toggling(false);
                        s->set_diagnostic_ok(false); s->set_diagnostic_message(slint::SharedString(err));
                        s->set_core_error_message(slint::SharedString(err));
                        push_toast(*s, err, "error");
                        if (ctx.sync_tray) ctx.sync_tray();
                    }
                    busy_guard->release();
                });
            };
            try {
                auto composed_exp = compose_workspace_v2(
                    data_dir, ctx.supervisor.binary_path(), ctx.secrets_dir, doc_snap, host_snap, active_id, prev_secrets, en);
                if (!composed_exp) { fail_toggle(composed_exp.error()); return; }
                auto composed = std::move(*composed_exp);
                std::string cfg_text = composed.kdl;
                on_ui_thread(ctx.weak_ui, [&ctx, composed = std::move(composed)](auto&) mutable {
                    ctx.running_selector_tag = composed.selector_tag;
                    ctx.running_selector_members = std::move(composed.selector_members);
                    ctx.last_secret_files = std::move(composed.secret_files);
                });
                busy_guard->dismiss();
                run_toggle(std::move(cfg_text), prefer_persistent, en);
            } catch (std::exception const& e) {
                fail_toggle(tr(en, "启动准备异常: ", "Start prep error: ") + std::string(e.what()));
            } catch (...) {
                fail_toggle(tr(en, "启动准备异常", "Start prep error"));
            }
        });
        if (!posted) {
            ctx.ui.set_core_toggling(false);
            busy_guard->release();
        }
    }
}
