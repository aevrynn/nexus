module desktop.window;

import std;
import config;
import desktop.bridge;
import provider.workspace_compose;
import desktop.slint;
import :models;
import :workspace;
import :controls;

namespace desktop_ui_helpers {
    auto resolve_effective_active_target(WorkspaceUiContext const& ctx) -> std::string {
        return active_proxy_selected_id(ctx.doc);
    }

    auto persist_workspace_and_host(WorkspaceUiContext& ctx, bool en) -> std::vector<std::string> {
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

    auto compose_workspace_v2(
        std::filesystem::path const& secrets_dir,
        desktop::WorkspaceDocument const& doc_snap,
        desktop::DesktopHostConfig const& host_snap,
        std::string_view active_id,
        std::span<std::string const> previous_secrets,
        bool en) -> std::expected<desktop::WorkspaceComposeResult, std::string> {
        auto workspace = desktop::workspace_to_json(doc_snap);
        auto host = desktop::desktop_host_to_core_json(host_snap);
        provider::WorkspaceComposeOptions opts{};
        opts.secrets_dir = desktop::os::path_to_utf8(secrets_dir);
        provider::WorkspaceComposeResult composed{};
        if (desktop::is_raw_config_mode(doc_snap)) {
            auto const* raw = desktop::active_raw_config(doc_snap);
            if (!raw || raw->kdl.empty()) {
                return std::unexpected(tr(en, "原始配置为空", "Raw config empty"));
            }
            opts.untrusted_raw_kdl = raw->untrusted;
            opts.override_dns = raw->override_dns;
            composed = provider::compose_raw_kdl_override(raw->kdl, host, opts, workspace);
        } else {
            opts.active_profile_id = active_id;
            opts.previous_secret_files.assign(previous_secrets.begin(), previous_secrets.end());
            opts.gc_orphan_secrets = !previous_secrets.empty();
            composed = provider::compose_workspace(workspace, host, opts);
        }
        if (!composed.ok || composed.kdl.empty()) {
            return std::unexpected(composed.errors.empty()
                ? tr(en, "生成运行配置失败", "Compose failed")
                : composed.errors.front());
        }
        return composed;
    }

    auto explain_workspace(
        std::filesystem::path const& data_dir, std::filesystem::path const& config_path,
        desktop::WorkspaceDocument const& doc, desktop::DesktopHostConfig const& host,
        std::string_view active, std::string_view inbound, std::string_view network, std::string_view target,
        std::string_view metadata, bool en) -> std::expected<ExplainSummary, std::string> {
        auto dir = desktop::create_unique_private_subdir(data_dir / "runtime", "explain");
        if (!dir) return std::unexpected(std::move(dir.error()));
        ScopedPrivateDir staged(std::move(*dir));
        auto composed = compose_workspace_v2(staged.path, doc, host, active, {}, en);
        if (!composed) return std::unexpected(std::move(composed.error()));
        auto summary = explain_rule(config_path, select_active_inbound_tag(host, inbound), network, target, metadata,
            composed->kdl, en);
        if (summary && !summary->outbound.empty()) {
            auto& outbound = summary->outbound;
            outbound = desktop::resolve_display_name(doc, outbound, en);
            if (outbound == "Proxy" || outbound == "proxy") outbound = tr(en, "默认", "Default");
        }
        return summary;
    }

    auto sync_system_proxy_with_inbounds(WorkspaceUiContext& ctx, bool en) -> void {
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

    auto recompose_active_workspace(
        WorkspaceUiContext& ctx,
        std::string target_id,
        bool reset_mode_rule) -> void {
        bool const en = is_en_ui(ctx.ui);
        if (ctx.supervisor.external()) {
            (void)persist_workspace_and_host(ctx, en);
            ctx.ui.set_diagnostic_ok(true);
            ctx.ui.set_diagnostic_message(slint::SharedString(
                tr(en, "已保存到本地工作区，系统服务使用独立配置", "Saved locally. The system service has its own config.")));
            return;
        }
        if (ctx.applying_config || ctx.host_transition_busy.load(std::memory_order_acquire)) {
            (void)persist_workspace_and_host(ctx, en);
            ctx.deferred_recompose.schedule(std::move(target_id), reset_mode_rule);
            ctx.ui.set_diagnostic_message(slint::SharedString(
                tr(en, "等待上一次配置变更完成…", "Waiting for the previous configuration change…")));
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

        ctx.applying_config = true;
        bool posted = ctx.worker.post([&ctx, doc_snap = std::move(doc_snap), host_snap = std::move(host_snap),
                         id = std::move(target_id), prev_secrets = std::move(prev_secrets),
                         data_dir, log_dir, prefer_persistent, reset_mode_rule, en]() mutable {
            auto fail_compose = [&ctx](std::string err) {
                on_ui_thread(ctx.weak_ui, [&ctx, err = std::move(err)](auto& s) {
                    s->set_diagnostic_ok(false);
                    s->set_diagnostic_message(slint::SharedString(err));
                    push_toast(*s, err, "error");
                    if (ctx.sync_tray) ctx.sync_tray();
                    finish_config_apply(ctx);
                });
            };
            try {
            auto composed_exp = compose_workspace_v2(
                ctx.secrets_dir, doc_snap, host_snap, id, prev_secrets, en);
            if (!composed_exp) { fail_compose(composed_exp.error()); return; }
            auto composed = std::move(*composed_exp);
            auto launch = validate_draft_config(ctx.config_path, ctx.supervisor, composed.kdl, en);
            if (!launch) {
                fail_compose(tr(en, "配置无效: ", "Config invalid: ") + launch.error());
                return;
            }

            bool const was_running = ctx.supervisor.running();
            bool const next_tun = launch->tun_inbound;
            std::string prev_cfg;
            bool prev_tun = false;
            if (was_running) {
                prev_cfg = read_file_text(ctx.config_path);
                auto previous = config::parse_launch_settings(prev_cfg);
                if (prev_cfg.empty() || !previous) {
                    fail_compose(tr(en, "无法读取当前运行配置", "Cannot read the current running configuration"));
                    return;
                }
                prev_tun = previous->tun_inbound;
            }

            if (was_running && prev_tun != next_tun) {
                if (ctx.lifecycle_busy.exchange(true, std::memory_order_acq_rel)) {
                    auto msg = tr(en, "操作进行中", "Busy");
                    on_ui_thread(ctx.weak_ui, [&ctx, msg = std::move(msg)](auto& s) {
                        s->set_diagnostic_ok(false); s->set_diagnostic_message(slint::SharedString(msg));
                        push_toast(*s, msg, "warn");
                        finish_config_apply(ctx);
                    });
                    return;
                }
                ScopedBusyGuards busy_guard(&ctx.lifecycle_busy);
                desktop::CoreStartOptions opts{.data_dir = data_dir, .log_dir = log_dir};
                desktop::TunPrivilegeProbe probe{};
                if (next_tun) {
                    auto elev = resolve_tun_elevation_for_start(
                        ctx.supervisor.binary_path(), ctx.config_path, data_dir, prefer_persistent, en, opts, probe);
                    if (!elev.ok) {
                        busy_guard.release();
                        on_ui_thread(ctx.weak_ui, [&ctx, probe, msg = std::move(elev.message), tone = elev.cancelled ? "warn" : "error"](auto& s) {
                            apply_tun_probe_to_ui(*s, probe);
                            s->set_diagnostic_ok(false); s->set_diagnostic_message(slint::SharedString(msg));
                            push_toast(*s, msg, tone);
                            finish_config_apply(ctx);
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
                if (!desktop::os::write_file_atomic_0600(ctx.config_path, composed.kdl)) {
                    fail_compose(tr(en, "保存配置失败", "Save failed"));
                    return;
                }
                ctx.supervisor.stop();
                if (!ctx.supervisor.start(ctx.config_path, opts)) {
                    auto err = tr(en, "重启失败", "Restart failed") + " · " + ctx.supervisor.last_error();
                    bool restored = desktop::os::write_file_atomic_0600(ctx.config_path, prev_cfg);
                    bool recovered = restored && ctx.supervisor.start(ctx.config_path, prev_opts);
                    busy_guard.release();
                    err += recovered ? tr(en, "，已恢复原配置", " · Restored the previous configuration")
                        : restored ? tr(en, "，原配置启动失败", " · Could not start the previous configuration")
                                   : tr(en, "，无法恢复原配置", " · Could not restore the previous configuration");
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
                        finish_config_apply(ctx);
                    });
                    return;
                }
                std::move(*launch).apply(ctx.http_ctrl);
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
                    finish_config_apply(ctx);
                });
                return;
            }

            if (!desktop::os::write_file_atomic_0600(ctx.config_path, composed.kdl)) {
                fail_compose(tr(en, "保存配置失败", "Save failed"));
                return;
            }
            auto complete = [&ctx, fail_compose, was_running, next_tun, reset_mode_rule, en,
                             prev_cfg = std::move(prev_cfg), launch = std::move(*launch),
                             composed = std::move(composed)](desktop::ReloadResult reload) mutable {
                if (was_running && !reload.ok && !reload.restart_required) {
                    auto msg = tr(en, "重载失败", "Reload failed") + " · " + reload.error;
                    if (read_file_text(ctx.config_path) != composed.kdl)
                        msg += tr(en, "，运行配置已被修改，保留当前文件", " · Kept the modified configuration file");
                    else if (!desktop::os::write_file_atomic_0600(ctx.config_path, prev_cfg))
                        msg += tr(en, "，无法恢复原配置", " · Could not restore the previous configuration");
                    fail_compose(std::move(msg));
                    return;
                }
                if (!reload.restart_required) std::move(launch).apply(ctx.http_ctrl);
                bool reset = reset_mode_rule && !reload.restart_required;
                if (was_running && reset) reset = ctx.http_ctrl.set_mode("rule", "").ok;
                auto msg = was_running ? tr(en, "已重载", "Reloaded") : tr(en, "已保存", "Saved");
                if (reload.restart_required) {
                    msg = tr(en, "需重启生效", "Restart required");
                    if (auto reasons = format_restart_reasons(reload.restart_reasons); !reasons.empty()) msg += " · " + reasons;
                }
                on_ui_thread(ctx.weak_ui, [&ctx, composed = std::move(composed), was_running, reset,
                                           reload = std::move(reload), msg = std::move(msg), next_tun](auto& s) mutable {
                    if (!reload.restart_required) {
                        ctx.running_selector_tag = std::move(composed.selector_tag);
                        ctx.running_selector_members = std::move(composed.selector_members);
                        if (reset) s->set_outbound_mode(slint::SharedString("rule"));
                        s->set_tun_enabled(next_tun);
                    }
                    ctx.last_secret_files = std::move(composed.secret_files);
                    if (was_running) apply_reload_status_to_ui(*s, reload);
                    s->set_diagnostic_ok(true);
                    s->set_diagnostic_message(slint::SharedString(msg));
                    push_toast(*s, msg, reload.restart_required ? "warn" : "success");
                    if (ctx.sync_tray) ctx.sync_tray();
                    finish_config_apply(ctx);
                });
            };
            if (was_running) follow_operation(ctx, ctx.http_ctrl.reload(), std::move(complete));
            else complete({});
            } catch (std::exception const& e) {
                fail_compose(tr(en, "应用配置异常: ", "Apply config error: ") + std::string(e.what()));
            } catch (...) {
                fail_compose(tr(en, "应用配置异常", "Apply config error"));
            }
        });
        if (!posted) finish_config_apply(ctx);
    }
}
