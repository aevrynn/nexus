module desktop.window;

import std;
import desktop.bridge;
import desktop.slint;
import :models;
import :workspace;
import :controls;

using desktop_ui_helpers::is_en_ui;
using desktop_ui_helpers::on_ui_thread;
using desktop_ui_helpers::tr;

auto desktop::run_window(char** argv) -> int {
    desktop::os::ignore_sigpipe();
    auto exe_dir = desktop::os::current_executable_dir();
    if (exe_dir.empty() && argv && argv[0]) exe_dir = std::filesystem::path(argv[0]).parent_path();
    auto paths = desktop::resolve_runtime_desktop_paths(exe_dir);
    (void)desktop::ensure_desktop_directories(paths);
    auto config_path = paths.runtime_config_path();
    slint::set_xdg_app_id("nexus-desktop");

    auto ui = nexus_ui::AppWindow::create();
    slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui(ui);
    auto blur_ctrl = std::make_shared<desktop::WindowBlurController>();
    desktop_ui_helpers::setup_native_window_blur(*ui, weak_ui, blur_ctrl);

    std::function<void()> show_window_from_ui;
    auto instance = desktop::SingleInstanceGuard::acquire("nexus-desktop", [weak_ui, &show_window_from_ui] {
        on_ui_thread(weak_ui, [&show_window_from_ui](auto& s) {
            if (show_window_from_ui) show_window_from_ui();
            else desktop_ui_helpers::show_main_window(*s);
        });
    });
    if (!instance) return 0;

    std::unique_ptr<desktop::ClientDatabase> client_db;
    std::string db_open_error;
    if (auto opened = desktop::ClientDatabase::open(paths.db_path()); opened) {
        client_db = std::make_unique<desktop::ClientDatabase>(std::move(*opened));
    } else {
        db_open_error = opened.error();
    }

    desktop::CoreSupervisor supervisor(paths.core_binary_path, paths.service_config_path);
    supervisor.set_runtime_dirs(paths.data_dir, paths.log_dir);
    desktop::HttpControlClient http_ctrl({}, 0);
    desktop::SystemProxyController sys_proxy;
    std::vector<desktop::OutboundGroupSnapshot> cached_groups;
    std::unordered_set<std::string> pinned_members;
    auto members = std::make_shared<desktop_ui_helpers::MemberModel>();
    auto& member_model = *members;
    desktop_ui_helpers::ConnectionsModelPipeline conn_models;
    desktop_ui_helpers::LogsModelPipeline log_models;
    ui->set_members(members);
    ui->set_connections(conn_models.model);
    ui->set_logs(log_models.model);
    std::deque<desktop::LogEntrySnapshot> cached_logs;
    std::mutex logs_mu;
    std::atomic<std::uint64_t> last_log_seq{0};
    desktop_ui_helpers::RateTracker rate_tracker;
    std::optional<std::chrono::steady_clock::time_point> core_started_at;
    std::atomic<bool> metrics_in_flight{false};
    std::atomic<bool> conns_in_flight{false};
    std::atomic<bool> lifecycle_busy{false};
    desktop::OutboundLedger ledger;
    std::atomic<bool> ledger_pending{false};
    std::optional<std::pair<std::uint64_t, std::uint64_t>> last_sample;
    int conn_poll_tick = 0;
    desktop::AsyncWorker worker;
    desktop::AsyncWorker probe_worker;

    auto loaded_prefs = (client_db ? desktop::load_ui_prefs_from_db(*client_db) : std::nullopt).value_or(desktop::UiPrefs{});
    desktop_ui_helpers::apply_prefs_to_ui(*ui, loaded_prefs, desktop::detect_system_locale());
    desktop_ui_helpers::clear_telemetry_ui(*ui);
    if (!db_open_error.empty()) {
        bool const en = is_en_ui(*ui);
        auto msg = tr(en, "无法打开本地配置存储", "Failed to open local storage");
        ui->set_diagnostic_ok(false);
        ui->set_diagnostic_message(slint::SharedString(msg));
        desktop_ui_helpers::push_toast(*ui, msg, "error");
    }
    if (supervisor.external()) {
        ui->set_system_proxy_supported(false);
        ui->set_system_proxy_enabled(false);
    } else worker.post([weak_ui] {
        bool supported = desktop::SystemProxyController::supported();
        on_ui_thread(weak_ui, [supported](auto& s) { s->set_system_proxy_supported(supported); });
    });

    auto persist_prefs = [&ui, &client_db] {
        if (client_db) (void)desktop::save_ui_prefs_to_db(*client_db, desktop_ui_helpers::capture_prefs_from_ui(*ui));
    };

    bool window_visible = true;
    std::function<void()> sync_tray;
    std::function<void()> on_window_shown;
    std::function<void()> on_window_hidden;
    std::atomic<bool> quit_once{false};

    desktop_ui_helpers::WorkspaceUiContext ws_ctx{
        *ui, weak_ui, worker, supervisor, http_ctrl, rate_tracker, core_started_at, lifecycle_busy,
        paths, config_path, sync_tray, client_db.get(),
        paths.secrets_dir(), {}, {}, {}, "proxy", {}, {}, &sys_proxy,
        &cached_groups, member_model, &pinned_members, {}, 0, db_open_error,
    };

    desktop::TrayController tray(desktop_ui_helpers::make_tray_callbacks(
        weak_ui, window_visible, sync_tray, on_window_shown, on_window_hidden, quit_once));
    sync_tray = [&] {
        desktop_ui_helpers::sync_tray_state(
            tray, supervisor, *ui, cached_groups, pinned_members, ws_ctx.doc, member_model.labels,
            desktop_ui_helpers::active_proxy_selected_id(ws_ctx.doc), window_visible);
    };
    ui->set_tray_native_active(tray.native_backend_active());

    auto record_traffic_totals = [&](std::uint64_t up_total, std::uint64_t down_total) {
        auto totals = std::pair{up_total, down_total};
        if (!client_db || last_sample == totals || ledger_pending.exchange(true)) return;
        bool posted = worker.post([&, totals] {
            auto reply = http_ctrl.request("GET", "/v1/traffic/outbounds");
            auto hour = std::chrono::floor<std::chrono::hours>(std::chrono::system_clock::now()).time_since_epoch().count();
            bool stored = reply.ok && ledger.consume(reply.body, [&](auto tag, auto up, auto down) {
                return client_db->record_traffic_delta(hour, tag, up, down).has_value();
            });
            desktop_ui_helpers::on_ui_thread(weak_ui, [&, stored, totals](auto&) {
                if (stored) last_sample = totals;
                ledger_pending.store(false);
            });
        });
        if (!posted) ledger_pending.store(false);
    };

    auto on_groups_synced = [&](std::vector<desktop::OutboundGroupSnapshot> const& groups,
                                std::optional<desktop::ModeSnapshot> const&) {
        if (desktop_ui_helpers::mirror_live_groups_to_db(ws_ctx, groups)) {
            desktop_ui_helpers::sync_workspace_to_ui(ws_ctx);
        }
    };

    auto poll_telemetry = [&](bool refresh_groups_too) {
        desktop_ui_helpers::poll_telemetry_async(
            weak_ui, worker, http_ctrl, cached_groups, pinned_members, member_model, rate_tracker, metrics_in_flight,
            refresh_groups_too, sync_tray, record_traffic_totals, on_groups_synced, supervisor.external() ? &supervisor : nullptr);
    };

    desktop_ui_helpers::LiveInspectController inspect_ctrl{
        *ui, weak_ui, worker, probe_worker, supervisor, http_ctrl, tray,
        cached_groups, pinned_members, member_model, conn_models, log_models, rate_tracker,
        cached_logs, logs_mu, last_log_seq, sync_tray, record_traffic_totals, on_groups_synced,
    };

    slint::Timer telemetry_timer;
    std::function<void()> schedule_telemetry;
    on_window_shown = [&] {
        if (schedule_telemetry) schedule_telemetry();
        if (supervisor.running()) {
            desktop_ui_helpers::refresh_speed_wave(*ui, rate_tracker);
            poll_telemetry(std::string_view(ui->get_active_node()).empty());
            if (ui->get_connections_live()) ui->invoke_refresh_connections();
            if (ui->get_active_tab() == 6) ui->invoke_refresh_logs();
            inspect_ctrl.sync_log_stream(true);
        }
    };
    on_window_hidden = [&] {
        if (schedule_telemetry) schedule_telemetry();
        inspect_ctrl.stop_log_stream();
        ui->set_rule_modal_open(false);
        ui->set_outbound_modal_open(false);
        ui->global<nexus_ui::WorkspaceState>().set_picker_open(false);
        ui->global<nexus_ui::CommandPaletteState>().invoke_close_palette();
        ui->global<nexus_ui::TooltipState>().invoke_hide();
        if (!ui->get_tray_show_speed()) {
            ui->set_download_rate(slint::SharedString("0.0 KB/s"));
            ui->set_upload_rate(slint::SharedString("0.0 KB/s"));
        }
        { std::lock_guard lk(logs_mu); cached_logs.clear(); }
        log_models.clear();
        conn_models.clear();
        conn_models.sync_selected_to_ui(*ui);
        worker.post([db = client_db.get()] { desktop::reclaim_process_memory(db); });
    };
    show_window_from_ui = [&] {
        desktop_ui_helpers::show_main_window(*ui); window_visible = true;
        on_window_shown(); sync_tray();
    };

    desktop_ui_helpers::bind_quick_control_callbacks(ws_ctx, sys_proxy, persist_prefs);
    desktop_ui_helpers::bind_workspace_callbacks(ws_ctx);
    desktop_ui_helpers::bind_tun_callbacks(ws_ctx, persist_prefs);

    ui->on_toggle_core([&] {
        if (ws_ctx.applying_config && !supervisor.running()) {
            desktop_ui_helpers::push_toast(*ui, tr(is_en_ui(*ui), "正在应用配置，请稍候", "Applying configuration. Try again shortly."), "warn");
            return;
        }
        ui->set_core_error_message(slint::SharedString(""));
        inspect_ctrl.reset_ws_fallback();
        bool const starting = !supervisor.running();
        if (starting) last_log_seq.store(0, std::memory_order_release);
        if (supervisor.external() && !starting) {
            inspect_ctrl.cancel_probes();
            inspect_ctrl.stop_log_stream();
            last_sample.reset();
        }
        ui->set_restore_outbound_mode(starting && !supervisor.external());
        auto sys_proxy_rebind = (starting && ui->get_system_proxy_enabled())
            ? desktop::select_system_proxy_endpoint(desktop_ui_helpers::read_inbounds_from_ui(*ui))
            : std::nullopt;
        desktop_ui_helpers::toggle_core_with_workspace(ws_ctx, [&, sys_proxy_rebind = std::move(sys_proxy_rebind)](
            std::string cfg_text, bool prefer_persistent, bool en) mutable {
            desktop_ui_helpers::toggle_core_async(
                weak_ui, worker, supervisor, sys_proxy, http_ctrl, sync_tray, cached_groups, pinned_members, member_model, rate_tracker,
                core_started_at, metrics_in_flight, lifecycle_busy, ws_ctx.paths.data_dir, ws_ctx.paths.log_dir, ws_ctx.config_path,
                std::move(cfg_text), prefer_persistent, en, std::move(sys_proxy_rebind));
        });
    });

    ui->global<nexus_ui::ControlInspectState>().on_restart_core([&] {
        bool en = is_en_ui(*ui);
        if (supervisor.external()) {
            desktop_ui_helpers::push_toast(*ui, tr(en, "请通过系统服务重启", "Restart using the system service manager"), "info");
            return;
        }
        if (!supervisor.running()) { desktop_ui_helpers::push_toast(*ui, tr(en, "未连接", "Disconnected"), "warn"); return; }
        if (ws_ctx.applying_config || lifecycle_busy.exchange(true, std::memory_order_acq_rel)) return;
        ui->set_core_error_message(slint::SharedString(""));
        inspect_ctrl.reset_ws_fallback();
        last_log_seq.store(0, std::memory_order_release);
        ui->set_core_toggling(true);
        desktop_ui_helpers::restart_core_async(
            weak_ui, worker, supervisor, http_ctrl, sync_tray, cached_groups, pinned_members, member_model, rate_tracker,
            core_started_at, metrics_in_flight, lifecycle_busy, ws_ctx.paths.data_dir, ws_ctx.paths.log_dir, ws_ctx.config_path,
            ui->get_tun_elevate_persistent(), en);
    });

    ui->on_copy_text([&](slint::SharedString text) {
        worker.post([s = std::string(text)] { (void)desktop::os::copy_text_to_clipboard(s); });
    });
    ui->on_copy_proxy_env([&] {
        if (supervisor.external()) return;
        bool en = is_en_ui(*ui);
        auto cmd = desktop_ui_helpers::build_proxy_env_from_inbounds(desktop_ui_helpers::read_inbounds_from_ui(*ui));
        if (cmd.empty()) { desktop_ui_helpers::push_toast(*ui, tr(en, "请先启用本地入站", "Enable inbound first"), "warn"); return; }
        worker.post([cmd = std::move(cmd)] { (void)desktop::os::copy_text_to_clipboard(cmd); });
        desktop_ui_helpers::push_toast(*ui, tr(en, "已复制终端命令", "Copied export"), "success");
    });
    ui->on_ui_prefs_changed(persist_prefs);
    ui->global<nexus_ui::Shortcuts>().on_shortcuts_changed(persist_prefs);

    desktop_ui_helpers::DesktopCallbacksContext cb_ctx{
        *ui, weak_ui, worker, probe_worker, supervisor, http_ctrl, client_db.get(), ws_ctx,
        ws_ctx.config_path, cached_groups, pinned_members, member_model, conn_models, log_models,
        cached_logs, logs_mu, last_log_seq, sync_tray, inspect_ctrl.probe_stop,
    };
    desktop_ui_helpers::CommandPaletteController palette_ctrl{
        *ui, weak_ui, probe_worker, supervisor, http_ctrl, ws_ctx, ws_ctx.config_path, cached_groups, persist_prefs,
    };
    struct ShutdownGuard {
        std::atomic<bool>& quit_once;
        desktop_ui_helpers::LiveInspectController& inspect_ctrl;
        desktop::TrayController& tray;
        desktop::AsyncWorker& worker;
        desktop::AsyncWorker& probe_worker;
        ~ShutdownGuard() {
            quit_once.store(true, std::memory_order_release);
            inspect_ctrl.shutdown();
            tray.stop();
            inspect_ctrl.probe_stop.request_stop();
            probe_worker.stop();
            worker.stop();
        }
    } shutdown_guard{quit_once, inspect_ctrl, tray, worker, probe_worker};
    ui->on_reload_config([&] {
        bool en = is_en_ui(*ui);
        if (!supervisor.running()) { desktop_ui_helpers::push_toast(*ui, tr(en, "未连接", "Disconnected"), "warn"); return; }
        if (ws_ctx.applying_config || lifecycle_busy.load(std::memory_order_acquire)) {
            desktop_ui_helpers::push_toast(*ui, tr(en, "正在应用配置，请稍候", "Applying configuration. Try again shortly."), "warn");
            return;
        }
        ws_ctx.applying_config = true;
        bool posted = worker.post([&, weak_ui, en] {
            desktop_ui_helpers::follow_operation(ws_ctx, http_ctrl.reload(), [&, weak_ui, en](auto res) {
                auto reasons = desktop_ui_helpers::format_restart_reasons(res.restart_reasons);
                std::string msg = res.restart_required
                    ? (reasons.empty() ? tr(en, "需重启生效", "Restart required") : (tr(en, "需重启生效: ", "Restart required: ") + reasons))
                    : res.ok ? tr(en, "已重载", "Reloaded")
                    : tr(en, "重载失败: ", "Reload failed: ") + res.error;
                on_ui_thread(weak_ui, [&ws_ctx, res = std::move(res), msg = std::move(msg)](auto& s) {
                    desktop_ui_helpers::apply_reload_status_to_ui(*s, res);
                    desktop_ui_helpers::push_toast(*s, msg, res.restart_required ? "warn" : res.ok ? "success" : "error");
                    desktop_ui_helpers::finish_config_apply(ws_ctx);
                });
            });
        });
        if (!posted) desktop_ui_helpers::finish_config_apply(ws_ctx);
    });

    desktop_ui_helpers::bind_secondary_callbacks(cb_ctx);
    inspect_ctrl.bind();
    palette_ctrl.bind();
    ui->on_refresh_profiles([&] { desktop_ui_helpers::refresh_workspace_from_disk(ws_ctx); });
    ui->on_quit_requested([&] { if (!quit_once.exchange(true, std::memory_order_acq_rel)) slint::quit_event_loop(); });
    ui->window().on_close_requested([&] {
        if (ui->get_close_to_tray() && tray.native_backend_active() && !quit_once.load(std::memory_order_acquire)) {
            window_visible = false; on_window_hidden(); sync_tray();
            return slint::CloseRequestResponse::HideWindow;
        }
        window_visible = false;
        if (!quit_once.exchange(true, std::memory_order_acq_rel)) slint::quit_event_loop();
        return slint::CloseRequestResponse::HideWindow;
    });

    slint::Timer startup_trim_timer;
    startup_trim_timer.start(slint::TimerMode::SingleShot, std::chrono::milliseconds(2500), [&] {
        worker.post([db = client_db.get()] {
            desktop::reclaim_process_memory(db);
        });
    });

    desktop::os::ResumeDetector resume{desktop::os::suspended_time()};
    auto refresh_telemetry = [&] {
        bool const tray_active = tray.native_backend_active();
        if (!window_visible && !tray_active) show_window_from_ui();
        else if (ui->get_tray_native_active() != tray_active) sync_tray();
        if (lifecycle_busy.load(std::memory_order_acquire)) return;
        bool const core_up = supervisor.running();
        if (resume.observe(desktop::os::suspended_time())) {
            if (window_visible) desktop_ui_helpers::recover_window_position(ui->window());
            if (core_up) {
                inspect_ctrl.cancel_probes();
                inspect_ctrl.reset_ws_fallback();
                rate_tracker.reset();
                if (window_visible) desktop_ui_helpers::refresh_speed_wave(*ui, rate_tracker);
                worker.post([&, endpoint = http_ctrl.endpoint_generation()] {
                    if (endpoint != http_ctrl.endpoint_generation() || !supervisor.running()) return;
                    auto reply = http_ctrl.notify_network_change();
                    if (!reply.ok) on_ui_thread(weak_ui, [&, endpoint](auto& s) {
                        if (endpoint != http_ctrl.endpoint_generation() || !s->get_core_running()) return;
                        s->set_diagnostic_ok(false);
                        s->set_diagnostic_message(slint::SharedString(tr(is_en_ui(*s),
                            "唤醒后无法通知内核更新网络", "Could not refresh the network after wake")));
                    });
                });
            }
        }
        if (!core_up && (core_started_at || ui->get_core_running())) {
            bool en = is_en_ui(*ui);
            inspect_ctrl.reset_ws_fallback();
            last_log_seq.store(0, std::memory_order_release);
            core_started_at.reset();
            ws_ctx.running_selector_members.clear();
            rate_tracker.reset();
            last_sample.reset();
            inspect_ctrl.cancel_probes();
            ui->set_core_running(false);
            ui->set_system_proxy_enabled(false);
            worker.post([&sys_proxy] { (void)sys_proxy.restore(); });
            auto err = supervisor.last_error();
            auto msg = supervisor.external() ? tr(en, "本机服务连接已断开", "Lost service connection")
                : err.empty() ? tr(en, "服务已退出", "Service exited") : (tr(en, "服务异常退出: ", "Service exited: ") + err);
            ui->set_diagnostic_ok(false); ui->set_diagnostic_message(slint::SharedString(msg));
            ui->set_core_error_message(slint::SharedString(msg));
            desktop_ui_helpers::push_toast(*ui, msg, "error");
            (void)tray.notify_if_hidden("Nexus", msg, desktop::TrayNotificationUrgency::error);
            desktop_ui_helpers::clear_telemetry_ui(*ui);
            desktop_ui_helpers::sync_workspace_to_ui(ws_ctx);
            sync_tray();
            return;
        }
        if (!window_visible) {
            if (core_up && ui->get_tray_show_speed()) poll_telemetry(false);
            return;
        }
        inspect_ctrl.sync_log_stream(core_up);
        if (core_up) {
            if (!ui->get_core_error_message().empty()) ui->set_core_error_message(slint::SharedString(""));
            if (!core_started_at) core_started_at = std::chrono::steady_clock::now();
            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - *core_started_at);
            ui->set_core_uptime(slint::SharedString(desktop_ui_helpers::format_uptime(elapsed)));
            bool const ws_up = inspect_ctrl.ws_live();
            if (!ws_up) poll_telemetry(std::string_view(ui->get_active_node()).empty());
            if (!ws_up && ui->get_connections_live() && (++conn_poll_tick % 2 == 0) &&
                !conns_in_flight.exchange(true, std::memory_order_acq_rel)) {
                bool posted = worker.post([&, weak_ui, endpoint = http_ctrl.endpoint_generation()] {
                    auto reply = http_ctrl.connections();
                    conns_in_flight.store(false, std::memory_order_release);
                    if (!reply.ok) return;
                    auto parsed = desktop::parse_connections_json(reply.body);
                    on_ui_thread(weak_ui, [&conn_models, &http_ctrl, &window_visible, endpoint, parsed = std::move(parsed)](auto& s) mutable {
                        if (window_visible && endpoint == http_ctrl.endpoint_generation() && s->get_core_running() && s->get_connections_live()) {
                            conn_models.replace(std::move(parsed));
                            conn_models.sync_selected_to_ui(*s);
                        }
                    });
                });
                if (!posted) conns_in_flight.store(false, std::memory_order_release);
            }
        }
    };
    schedule_telemetry = [&] {
        telemetry_timer.start(slint::TimerMode::Repeated, std::chrono::seconds(window_visible ? 1 : 5), refresh_telemetry);
    };

    if (!loaded_prefs.start_minimized || !tray.native_backend_active()) {
        desktop_ui_helpers::show_main_window(*ui); window_visible = true;
    } else {
        window_visible = false;
        desktop::reclaim_process_memory(client_db.get());
    }
    schedule_telemetry();
    sync_tray();
    if (supervisor.external()) ui->invoke_toggle_core();
    slint::run_event_loop(slint::EventLoopMode::RunUntilQuit);
    quit_once.store(true, std::memory_order_release);
    persist_prefs();
    inspect_ctrl.probe_stop.request_stop();
    inspect_ctrl.shutdown();
    tray.stop();
    probe_worker.stop();
    worker.stop();
    (void)sys_proxy.restore();
    supervisor.stop();
    return 0;
}
