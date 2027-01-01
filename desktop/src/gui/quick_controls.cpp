module desktop.window;

import std;
import desktop.bridge;
import desktop.slint;
import :models;
import :workspace;
import :controls;

namespace desktop_ui_helpers {
    auto bind_quick_control_callbacks(
        WorkspaceUiContext& ws_ctx,
        desktop::SystemProxyController& sys_proxy,
        std::function<void()> const& persist_prefs) -> void {
        auto& ui = ws_ctx.ui;

        ui.on_toggle_system_proxy([&ws_ctx, &sys_proxy](bool on) {
            auto& u = ws_ctx.ui;
            bool const en = is_en_ui(u);
            if (ws_ctx.supervisor.external() && on) {
                u.set_system_proxy_enabled(false);
                push_toast(u, tr(en, "当前使用独立服务的入站", "The service has its own inbounds"), "info");
                return;
            }
            auto endpoint = on ? desktop::select_system_proxy_endpoint(read_inbounds_from_ui(u)) : std::nullopt;
            if (on && !endpoint) {
                u.set_system_proxy_enabled(false);
                push_toast(u, tr(en, "请先启用本地入站", "Enable inbound first"), "warn");
                if (ws_ctx.sync_tray) ws_ctx.sync_tray();
                return;
            }
            bool const core_up = ws_ctx.supervisor.running();
            ws_ctx.worker.post([&ws_ctx, &sys_proxy, on, endpoint, en, core_up] {
                bool ok = on ? sys_proxy.enable(endpoint->first, endpoint->second) : sys_proxy.restore();
                on_ui_thread(ws_ctx.weak_ui, [&ws_ctx, active = ok && on, on, ok, en, core_up, endpoint](auto& s) {
                    s->set_system_proxy_enabled(active);
                    if (!ok) push_toast(*s, tr(en, "系统代理失败", "System proxy failed"), "error");
                    else if (on && !core_up) push_toast(*s, tr(en, "系统代理已就绪", "System proxy ready"), "warn");
                    else if (on && endpoint) push_toast(*s, tr(en, "系统代理 → ", "Proxy → ") + desktop::format_host_port(endpoint->first, std::to_string(endpoint->second)), "success");
                    else push_toast(*s, tr(en, "系统代理已关闭", "System proxy off"), "info");
                    if (ws_ctx.sync_tray) ws_ctx.sync_tray();
                });
            });
        });

        ui.on_switch_outbound_mode([&ws_ctx, persist_prefs](slint::SharedString mode) {
            std::string requested(mode);
            if (requested != "rule" && requested != "global" && requested != "direct") return;
            if (ws_ctx.ui.get_core_toggling()) return;
            if (!ws_ctx.ui.get_core_running()) {
                ws_ctx.ui.set_outbound_mode(mode);
                if (persist_prefs) persist_prefs();
                if (ws_ctx.sync_tray) ws_ctx.sync_tray();
                return;
            }
            // The group being browsed is not an override for the global outbound.
            ws_ctx.ui.set_restore_outbound_mode(false);
            auto endpoint = ws_ctx.http_ctrl.endpoint_generation();
            bool posted = ws_ctx.worker.post([&ws_ctx, persist_prefs, endpoint, requested = std::move(requested)] {
                if (endpoint != ws_ctx.http_ctrl.endpoint_generation()) return;
                auto reply = ws_ctx.http_ctrl.set_mode(requested);
                auto confirmed = reply.ok && desktop::parse_mode_json(reply.body).mode == requested;
                on_ui_thread(ws_ctx.weak_ui, [&ws_ctx, persist_prefs, endpoint, confirmed, requested,
                                               reply = std::move(reply)](auto& s) {
                    if (endpoint != ws_ctx.http_ctrl.endpoint_generation() || !s->get_core_running()) return;
                    s->set_diagnostic_ok(confirmed);
                    if (confirmed) {
                        s->set_outbound_mode(slint::SharedString(requested));
                        if (persist_prefs) persist_prefs();
                    } else {
                        bool const en = is_en_ui(*s);
                        auto err = reply.ok ? tr(en, "未确认路由模式", "Route mode not confirmed")
                            : tr(en, "切换模式失败: ", "Mode failed: ") + sanitize_http_error(reply.status_code, reply.body, en);
                        s->set_diagnostic_message(slint::SharedString(err));
                        push_toast(*s, err, "error");
                    }
                    if (ws_ctx.sync_tray) ws_ctx.sync_tray();
                });
            });
            if (!posted) push_toast(ws_ctx.ui, tr(is_en_ui(ws_ctx.ui), "切换模式失败", "Mode change failed"), "error");
        });
    }

    auto restart_core_async(
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui,
        desktop::AsyncWorker& worker,
        desktop::CoreSupervisor& supervisor,
        desktop::HttpControlClient& http_ctrl,
        std::function<void()> on_tray_sync,
        std::vector<desktop::OutboundGroupSnapshot>& cached_groups,
        std::unordered_set<std::string> const& pinned_members,
        MemberModel& member_model,
        RateTracker& rate_tracker,
        std::optional<std::chrono::steady_clock::time_point>& core_started_at,
        std::atomic<bool>& metrics_in_flight,
        std::atomic<bool>& lifecycle_busy,
        std::filesystem::path const& data_dir,
        std::filesystem::path const& log_dir,
        std::filesystem::path const& config_path,
        bool prefer_persistent_tun,
        bool en) -> void {
        bool posted = worker.post([&, weak_ui, data_dir, log_dir, config_path, en, prefer_persistent_tun,
                                   on_tray_sync = std::move(on_tray_sync)]() mutable {
            bool running = supervisor.running();
            bool cancelled = false;
            std::optional<desktop::TunPrivilegeProbe> refreshed_probe;
            std::string summary, diag_err;
            try {
            auto launch = prepare_config_before_start(config_path, supervisor, {}, en);
            if (!launch) {
                diag_err = std::move(launch.error());
                summary = tr(en, "配置无效，已取消重启", "Restart cancelled because the configuration is invalid") + " · " + diag_err;
            } else {
                desktop::CoreStartOptions start_opts{.data_dir = data_dir, .log_dir = log_dir};
                bool elev_ok = true;
                if (launch->tun_inbound) {
                    desktop::TunPrivilegeProbe p{};
                    auto elev = resolve_tun_elevation_for_start(
                        supervisor.binary_path(), config_path, data_dir, prefer_persistent_tun, en, start_opts, p);
                    refreshed_probe = std::move(p);
                    if (!elev.ok) {
                        elev_ok = false;
                        cancelled = elev.cancelled;
                        diag_err = elev.message;
                        summary = elev.cancelled ? elev.message : (tr(en, "TUN 授权失败: ", "TUN auth failed: ") + elev.message);
                    }
                }
                if (elev_ok) {
                    supervisor.stop();
                    if (supervisor.start(config_path, start_opts)) {
                        running = true;
                        std::move(*launch).apply(http_ctrl);
                        summary = tr(en, "已重启", "Restarted");
                    } else {
                        running = false;
                        cancelled = supervisor.last_start_cancelled();
                        diag_err = supervisor.last_error();
                        summary = tr(en, "重启失败: ", "Restart failed: ") + diag_err;
                    }
                }
            }
            } catch (...) {
                running = supervisor.running();
                diag_err = tr(en, "重启操作异常", "Could not complete the restart");
                summary = diag_err;
            }
            on_ui_thread(weak_ui, [&, weak_ui, running, cancelled, on_tray_sync = std::move(on_tray_sync),
                                   refreshed_probe = std::move(refreshed_probe),
                                   summary = std::move(summary), diag_err = std::move(diag_err)](auto& s) mutable {
                if (refreshed_probe) apply_tun_probe_to_ui(*s, *refreshed_probe);
                s->set_core_running(running);
                s->set_diagnostic_ok(diag_err.empty() || cancelled);
                s->set_diagnostic_message(slint::SharedString(cancelled ? "" : diag_err));
                s->set_core_error_message(slint::SharedString((!running && !cancelled && !diag_err.empty()) ? diag_err : ""));
                if (running && diag_err.empty()) {
                    clear_runtime_health_ui(*s);
                    core_started_at = std::chrono::steady_clock::now();
                    rate_tracker.reset();
                    s->set_core_uptime(slint::SharedString("00:00:00"));
                    poll_telemetry_async(weak_ui, worker, http_ctrl, cached_groups, pinned_members, member_model, rate_tracker,
                                         metrics_in_flight, true, on_tray_sync);
                } else if (!running) {
                    core_started_at.reset();
                    rate_tracker.reset();
                    clear_telemetry_ui(*s);
                }
                s->set_core_toggling(false);
                push_toast(*s, summary, cancelled ? "warn" : !diag_err.empty() ? "error" : "success");
                if (on_tray_sync) on_tray_sync();
                lifecycle_busy.store(false, std::memory_order_release);
            });
        });
        if (!posted) {
            lifecycle_busy.store(false, std::memory_order_release);
            on_ui_thread(weak_ui, [](auto& s) { s->set_core_toggling(false); });
        }
    }
}
