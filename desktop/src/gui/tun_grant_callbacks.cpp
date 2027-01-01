module desktop.window;

import std;
import desktop.bridge;
import desktop.slint;
import :models;
import :workspace;
import :controls;

namespace desktop_ui_helpers {
    auto bind_tun_grant_callbacks(WorkspaceUiContext& ws_ctx) -> void {
        ws_ctx.ui.on_grant_tun_privilege([&ws_ctx] {
            if (ws_ctx.applying_config || ws_ctx.lifecycle_busy.exchange(true, std::memory_order_acq_rel)) return;
            auto busy_guard = std::make_shared<ScopedBusyGuards>(&ws_ctx.lifecycle_busy);
            bool const en = is_en_ui(ws_ctx.ui);
            auto const data_dir = ws_ctx.paths.data_dir;
            ws_ctx.ui.set_tun_privilege_busy(true);
            ws_ctx.ui.set_core_toggling(true);
            bool posted = ws_ctx.worker.post([&ws_ctx, busy_guard, data_dir, en] {
                desktop::ElevationResult res{};
                std::optional<desktop::TunPrivilegeProbe> probe;
                try {
                    res = desktop::grant_persistent_tun_privilege(ws_ctx.supervisor.binary_path(), en, ws_ctx.config_path, data_dir);
                    probe = desktop::probe_tun_privilege(ws_ctx.supervisor.binary_path());
                } catch (std::exception const& e) {
                    res = {false, false, tr(en, "授权异常: ", "Grant error: ") + std::string(e.what())};
                } catch (...) {
                    res = {false, false, tr(en, "授权异常", "Grant error")};
                }
                slint::invoke_from_event_loop([&ws_ctx, weak_ui = ws_ctx.weak_ui, busy_guard,
                                               res = std::move(res), probe = std::move(probe)]() mutable {
                    if (auto strong = weak_ui.lock()) {
                        auto& s = *strong;
                        if (probe) apply_tun_probe_to_ui(*s, *probe);
                        s->set_tun_privilege_busy(false);
                        s->set_core_toggling(false);
                        push_toast(*s, res.message, res.ok ? "success" : res.cancelled ? "warn" : "error");
                    }
                    busy_guard->release();
                });
            });
            if (!posted) {
                ws_ctx.ui.set_tun_privilege_busy(false);
                ws_ctx.ui.set_core_toggling(false);
                busy_guard->release();
            }
        });

        ws_ctx.ui.on_revoke_tun_privilege([&ws_ctx] {
            if (ws_ctx.applying_config || ws_ctx.lifecycle_busy.exchange(true, std::memory_order_acq_rel)) return;
            auto busy_guard = std::make_shared<ScopedBusyGuards>(&ws_ctx.lifecycle_busy);
            bool const en = is_en_ui(ws_ctx.ui);
            bool const tun_active = ws_ctx.ui.get_tun_enabled();
            ws_ctx.ui.set_tun_privilege_busy(true);
            ws_ctx.ui.set_core_toggling(true);
            bool posted = ws_ctx.worker.post([&ws_ctx, busy_guard, en, tun_active] {
                bool stopped_helper = false;
                desktop::ElevationResult res{};
                std::optional<desktop::TunPrivilegeProbe> probe;
                std::string msg;
                try {
                    stopped_helper = ws_ctx.supervisor.using_persistent_helper();
                    if (stopped_helper) ws_ctx.supervisor.stop();
                    res = desktop::revoke_persistent_tun_privilege(ws_ctx.supervisor.binary_path(), en);
                    probe = desktop::probe_tun_privilege(ws_ctx.supervisor.binary_path());
                    bool const core_up = ws_ctx.supervisor.running();
                    msg = (res.ok && stopped_helper) ? tr(en, "已撤销授权", "Grant revoked")
                        : (res.ok && core_up && tun_active) ? tr(en, "重启后生效", "Effective on restart")
                        : res.message;
                } catch (std::exception const& e) {
                    msg = tr(en, "撤销授权异常: ", "Revoke error: ") + std::string(e.what());
                } catch (...) {
                    msg = tr(en, "撤销授权异常", "Revoke error");
                }
                slint::invoke_from_event_loop([&ws_ctx, weak_ui = ws_ctx.weak_ui, busy_guard, stopped_helper,
                                               ok = res.ok, cancelled = res.cancelled,
                                               msg = std::move(msg), probe = std::move(probe)]() mutable {
                    if (auto strong = weak_ui.lock()) {
                        auto& s = *strong;
                        if (probe) apply_tun_probe_to_ui(*s, *probe);
                        if (stopped_helper) {
                            s->set_core_running(false);
                            ws_ctx.core_started_at.reset();
                            ws_ctx.rate_tracker.reset();
                            clear_telemetry_ui(*s);
                        }
                        s->set_tun_privilege_busy(false);
                        s->set_core_toggling(false);
                        push_toast(*s, msg, ok ? "success" : cancelled ? "warn" : "error");
                        if (stopped_helper && ws_ctx.sync_tray) ws_ctx.sync_tray();
                    }
                    busy_guard->release();
                });
            });
            if (!posted) {
                ws_ctx.ui.set_tun_privilege_busy(false);
                ws_ctx.ui.set_core_toggling(false);
                busy_guard->release();
            }
        });
    }
}
