module desktop.window;

import std;
import desktop.bridge;
import desktop.slint;
import :models;
import :workspace;

namespace desktop_ui_helpers {
    auto ensure_workspace_models_bound(WorkspaceUiContext& ctx) -> void {
        if (ctx.workspace_models_bound) return;
        ctx.workspace_models_bound = true;
        auto const& ws = ctx.ui.global<nexus_ui::WorkspaceState>();
        ws.set_picker_items(ctx.picker_model);
        ws.set_filtered_outbounds(ctx.filtered_outbounds_model);
        ws.set_ws_groups(ctx.ws_groups_model);
        ws.set_subscriptions(ctx.subscriptions_model);
        ws.set_routing_schemes(ctx.routing_schemes_model);
        ws.set_routing_rules(ctx.routing_rules_model);
        ws.set_rule_sets(ctx.rule_sets_model);
        ws.set_raw_configs(ctx.raw_configs_model);
    }

    static auto load_workspace_state(WorkspaceUiContext& ctx, bool initial) -> void {
        if (ctx.db) {
            // UI writes already update ctx.doc. Sample before loading, so a concurrent
            // commit cannot mark an older snapshot as current. Retry on read errors.
            auto const version = ctx.db->external_data_version();
            if (!version || version != ctx.workspace_data_version) {
                if (auto loaded = ctx.db->load_workspace(); loaded) {
                    ctx.doc = std::move(*loaded);
                    ctx.workspace_data_version = version;
                } else {
                    if (initial || ctx.workspace_data_version) {
                        auto const msg = tr(is_en_ui(ctx.ui), "工作区读取失败，已暂停保存。请修复数据库后重新打开出站。",
                            "Could not load the workspace. Repair the database and reopen Outbounds to resume saving.");
                        ctx.ui.set_diagnostic_ok(false);
                        ctx.ui.set_diagnostic_message(slint::SharedString(msg));
                        push_toast(ctx.ui, msg, "error");
                    }
                    ctx.workspace_data_version.reset();
                    if (initial) ctx.doc = desktop::make_default_workspace();
                }
            }
            ctx.host = desktop::load_host_config_from_db(
                *ctx.db, ctx.paths.data_dir, ctx.secrets_dir, {}, ctx.paths.cache_dir, ctx.paths.core_log_file());
            if (auto tel = ctx.db->load_telemetry(); tel) ctx.telemetry = std::move(*tel);
        } else if (initial) {
            ctx.doc = desktop::make_default_workspace();
            ctx.host = desktop::make_default_desktop_host_config(
                ctx.paths.data_dir, {}, ctx.paths.cache_dir, ctx.paths.core_log_file());
        }
        if (ensure_workspace_ready(ctx.doc, ctx.telemetry) && ctx.db) {
            (void)persist_workspace_db(ctx);
            (void)persist_telemetry_db(ctx);
        }
    }

    auto refresh_workspace_from_disk(WorkspaceUiContext& ctx) -> void {
        load_workspace_state(ctx, false);
        auto notices = desktop::normalize_desktop_host_config(ctx.host, is_en_ui(ctx.ui));
        sync_workspace_to_ui(ctx);
        sync_webdav_fields_to_ui(ctx);
        ctx.ui.global<nexus_ui::WorkspaceState>().set_host_notice(
            slint::SharedString(notices.empty() ? "" : notices.front()));
        if (ctx.sync_tray) ctx.sync_tray();
    }

    auto bind_workspace_callbacks(WorkspaceUiContext& ctx) -> void {
        std::error_code ec;
        std::filesystem::create_directories(ctx.paths.data_dir / "runtime", ec);
        ctx.secrets_dir = ctx.paths.secrets_dir();
        ctx.config_path = ctx.paths.runtime_config_path();

        load_workspace_state(ctx, true);
        ctx.host.control_socket.clear();

        auto init_ctl = parse_host_control_config(ctx.host);
        ctx.http_ctrl.set_endpoint(init_ctl.http_host, init_ctl.http_port);
        ctx.http_ctrl.set_bearer_token(init_ctl.bearer_token);

        auto notices = desktop::normalize_desktop_host_config(ctx.host, is_en_ui(ctx.ui));
        sync_workspace_to_ui(ctx);
        bind_workspace_sync_callbacks(ctx);
        bind_structured_modal_callbacks(ctx);
        bind_picker_callbacks(ctx);
        bind_profile_callbacks(ctx);
        bind_dns_host_storage_advanced_callbacks(ctx);
        if (!notices.empty()) {
            ctx.ui.global<nexus_ui::WorkspaceState>().set_host_notice(slint::SharedString(notices.front()));
        }
    }
}
