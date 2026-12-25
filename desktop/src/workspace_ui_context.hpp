// Workspace v2 UI context & persistent Slint VectorModel handles (preserves ListView scroll positions across syncs).
#pragma once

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
        MemberModelPipeline& member_models;
        std::unordered_set<std::string>* pinned_members = nullptr;
        std::unordered_set<std::string> picker_selected_ids;
        std::uint64_t last_control_generation = 0;
        std::string db_open_error;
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

        [[nodiscard]] auto display_name(std::string_view ref, bool is_en) const -> std::string {
            return desktop::resolve_display_name(doc, ref, is_en, &member_models.labels);
        }
    };

    inline auto ensure_workspace_models_bound(WorkspaceUiContext& ctx) -> void {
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
}
