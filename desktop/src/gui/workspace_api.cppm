module desktop.window:workspace;

import std;
import desktop.bridge;
import desktop.slint;
import :models;

namespace desktop_ui_helpers {
    struct WorkspaceUiContext {
        nexus_ui::AppWindow& ui;
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui;
        desktop::AsyncWorker& worker;
        desktop::CoreSupervisor& supervisor;
        desktop::HttpControlClient& http_ctrl;
        RateTracker& rate_tracker;
        std::optional<std::chrono::steady_clock::time_point>& core_started_at;
        std::atomic<bool>& lifecycle_busy;
        desktop::DesktopPaths paths;
        std::filesystem::path config_path;
        std::function<void()>& sync_tray;
        desktop::ClientDatabase* db = nullptr;

        std::filesystem::path secrets_dir;
        desktop::WorkspaceDocument doc;
        desktop::DesktopHostConfig host;
        desktop::TelemetryStoreData telemetry;
        std::string running_selector_tag = "proxy";
        std::vector<std::string> running_selector_members;
        std::vector<std::string> last_secret_files;
        desktop::SystemProxyController* sys_proxy = nullptr;
        std::vector<desktop::OutboundGroupSnapshot>* cached_groups = nullptr;
        MemberModel& member_model;
        std::unordered_set<std::string>* pinned_members = nullptr;
        std::unordered_set<std::string> picker_selected_ids;
        std::uint64_t last_control_generation = 0;
        std::string db_open_error;
        std::optional<std::int64_t> workspace_data_version = std::nullopt;
        std::atomic<bool> host_transition_busy{false};
        std::vector<std::function<void()>> deferred_host_commits;
        DeferredRecomposeState deferred_recompose;
        std::function<void(std::string, bool)> run_deferred_recompose;
        ImportCancellationToken ovpn_import_token;

        // Persistent Slint VectorModels bound once to WorkspaceState so in-place updates preserve ListView scroll offset
        bool workspace_models_bound = false;
        std::shared_ptr<slint::VectorModel<nexus_ui::PickerChoiceItem>> picker_model =
            std::make_shared<slint::VectorModel<nexus_ui::PickerChoiceItem>>();
        std::shared_ptr<slint::VectorModel<nexus_ui::WorkspaceProfileRow>> filtered_outbounds_model =
            std::make_shared<slint::VectorModel<nexus_ui::WorkspaceProfileRow>>();
        std::shared_ptr<slint::VectorModel<nexus_ui::WorkspaceGroupRow>> ws_groups_model =
            std::make_shared<slint::VectorModel<nexus_ui::WorkspaceGroupRow>>();
        std::shared_ptr<slint::VectorModel<nexus_ui::WorkspaceSubRow>> subscriptions_model =
            std::make_shared<slint::VectorModel<nexus_ui::WorkspaceSubRow>>();
        std::shared_ptr<slint::VectorModel<nexus_ui::WorkspaceRoutingRow>> routing_schemes_model =
            std::make_shared<slint::VectorModel<nexus_ui::WorkspaceRoutingRow>>();
        std::shared_ptr<slint::VectorModel<nexus_ui::WorkspaceRuleRow>> routing_rules_model =
            std::make_shared<slint::VectorModel<nexus_ui::WorkspaceRuleRow>>();
        std::shared_ptr<slint::VectorModel<nexus_ui::WorkspaceRuleSetRow>> rule_sets_model =
            std::make_shared<slint::VectorModel<nexus_ui::WorkspaceRuleSetRow>>();
        std::shared_ptr<slint::VectorModel<nexus_ui::WorkspaceRawConfigRow>> raw_configs_model =
            std::make_shared<slint::VectorModel<nexus_ui::WorkspaceRawConfigRow>>();
        bool clipboard_import_pending = false;

        [[nodiscard]] auto display_name(std::string_view ref, bool is_en) const -> std::string {
            return desktop::resolve_display_name(doc, ref, is_en, &member_model.labels);
        }
    };

    auto ensure_workspace_models_bound(WorkspaceUiContext& ctx) -> void;
    auto has_any_enabled_inbound(desktop::DesktopHostConfig const& h) -> bool;
    auto select_active_inbound_tag(desktop::DesktopHostConfig const& h, std::string_view preferred = {}) -> std::string;
    auto persist_workspace_db(WorkspaceUiContext& ctx) -> bool;
    auto persist_host_db(WorkspaceUiContext& ctx) -> bool;
    auto persist_telemetry_db(WorkspaceUiContext& ctx) -> bool;
    auto next_temp_runtime_path(std::filesystem::path const& data_dir, std::string_view prefix, std::string_view ext = ".json") -> std::filesystem::path;
    auto make_temp_compose_workspace(std::filesystem::path const& data_dir, desktop::WorkspaceDocument const& doc) -> ScopedTempFile;
    auto make_temp_compose_host(std::filesystem::path const& data_dir, desktop::DesktopHostConfig const& host) -> ScopedTempFile;
    auto sync_offline_group_members_to_ui(
        WorkspaceUiContext& ctx, desktop::GroupItem const& group, desktop::WorkspaceTargetIndex const& targets,
        std::span<std::string_view const> ids, desktop::TelemetryStoreData::DelayIndex const& delays) -> void;
    auto sync_offline_group_members_to_ui(WorkspaceUiContext& ctx, std::string_view rail_group_id) -> void;
    auto mirror_live_groups_to_db(
        WorkspaceUiContext& ctx,
        std::vector<desktop::OutboundGroupSnapshot> const& groups) -> bool;
    auto sync_storage_paths_to_ui(WorkspaceUiContext& ctx) -> void;
    auto refresh_outbound_library(WorkspaceUiContext& ctx) -> void;
    auto sync_workspace_to_ui(WorkspaceUiContext& ctx) -> void;
    auto storage_error_text(WorkspaceUiContext const& ctx, std::string_view detail = {}) -> std::string;
    auto require_writable_db(WorkspaceUiContext& ctx) -> bool;
    auto commit_workspace_mutation(
        WorkspaceUiContext& ctx, desktop::WorkspaceDocument candidate, std::string* err_out = nullptr) -> bool;
    auto release_host_transition(WorkspaceUiContext& ctx) -> void;
    auto commit_host_mutation(
        WorkspaceUiContext& ctx, desktop::DesktopHostConfig candidate, std::string* err_out = nullptr) -> bool;
    auto persist_workspace_and_host(WorkspaceUiContext& ctx, bool en) -> std::vector<std::string>;
    auto resolve_effective_active_target(WorkspaceUiContext const& ctx) -> std::string;

    // Pure Core Workspace v2 composer (supports both managed Workspace v2 and Settings->Advanced Raw Config).
    auto compose_workspace_v2(
        std::filesystem::path const& data_dir,
        std::filesystem::path const& binary_path,
        std::filesystem::path const& secrets_dir,
        desktop::WorkspaceDocument const& doc_snap,
        desktop::DesktopHostConfig const& host_snap,
        std::string_view active_id,
        std::span<std::string const> previous_secrets,
        bool en) -> std::expected<desktop::WorkspaceComposeResult, std::string>;
    auto sync_system_proxy_with_inbounds(WorkspaceUiContext& ctx, bool en) -> void;
    auto recompose_active_workspace(
        WorkspaceUiContext& ctx,
        std::string target_id = {},
        bool reset_mode_rule = false) -> void;

    template <typename ToggleFn>
    auto toggle_core_with_workspace(WorkspaceUiContext& ctx, ToggleFn&& run_toggle) -> void {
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

    auto sync_webdav_fields_to_ui(WorkspaceUiContext& ctx) -> void;
    auto import_share_bundle_async(WorkspaceUiContext& ctx, std::string uri) -> void;
    auto bind_workspace_sync_callbacks(WorkspaceUiContext& ctx) -> void;
    auto make_unique_scheme_id(
        std::vector<desktop::RoutingScheme> const& schemes,
        std::string_view name) -> std::string;
    auto make_unique_rule_id(
        std::vector<desktop::RoutingRule> const& rules,
        std::string_view prefix = "r-") -> std::string;
    auto bind_structured_modal_callbacks(WorkspaceUiContext& ctx) -> void;
    auto bind_picker_callbacks(WorkspaceUiContext& ctx) -> void;
    auto reset_editor_for_new_outbound(WorkspaceUiContext& ctx) -> void;
    auto populate_editor_for_outbound(WorkspaceUiContext& ctx, std::string_view id_sv) -> void;
    auto reset_editor_for_new_group(WorkspaceUiContext& ctx) -> void;
    auto populate_editor_for_group(WorkspaceUiContext& ctx, std::string_view id_sv) -> void;

    // Core-powered subscription refresh: fetches remote payload & delegates parsing/reconciliation to
    // `nexus workspace refresh-subscription --format auto` (URI/Base64/SIP008/Clash YAML/Sing-Box JSON + full_config).
    auto refresh_subscription_async(WorkspaceUiContext& ctx, std::string target_sub_id) -> void;
    auto import_ovpn_content_async(
        WorkspaceUiContext& ctx,
        std::string ovpn_text,
        std::string source_name = "ovpn") -> void;
    auto cancel_in_flight_ovpn_import(WorkspaceUiContext& ctx) -> void;
    auto bind_ovpn_import_callbacks(WorkspaceUiContext& ctx) -> void;
    auto bind_routing_callbacks(WorkspaceUiContext& ctx) -> void;
    auto bind_profile_callbacks(WorkspaceUiContext& ctx) -> void;
    auto bind_dns_host_storage_advanced_callbacks(WorkspaceUiContext& ctx) -> void;
    auto refresh_workspace_from_disk(WorkspaceUiContext& ctx) -> void;
    auto bind_workspace_callbacks(WorkspaceUiContext& ctx) -> void;
}
