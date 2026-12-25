module desktop.window:controls;

import std;
import desktop.bridge;
import desktop.slint;
import :models;
import :workspace;

namespace desktop_ui_helpers {
    auto bind_tun_grant_callbacks(WorkspaceUiContext& ws_ctx) -> void;
    auto toggle_core_async(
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
        std::optional<std::pair<std::string, std::uint16_t>> sys_proxy_rebind = std::nullopt) -> void;
    auto bind_tun_callbacks(WorkspaceUiContext& ws_ctx, std::function<void()> persist_prefs) -> void;
    auto bind_quick_control_callbacks(
        WorkspaceUiContext& ws_ctx,
        desktop::SystemProxyController& sys_proxy,
        std::function<void()> const& persist_prefs) -> void;
    auto restart_core_async(
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui,
        desktop::AsyncWorker& worker,
        desktop::CoreSupervisor& supervisor,
        desktop::HttpControlClient& http_ctrl,
        std::function<void()> on_tray_sync,
        std::vector<desktop::OutboundGroupSnapshot>& cached_groups,
        std::unordered_set<std::string> const& pinned_members,
        MemberModelPipeline& member_models,
        RateTracker& rate_tracker,
        std::optional<std::chrono::steady_clock::time_point>& core_started_at,
        std::atomic<bool>& metrics_in_flight,
        std::atomic<bool>& lifecycle_busy,
        std::filesystem::path const& data_dir,
        std::filesystem::path const& log_dir,
        std::filesystem::path const& config_path,
        bool prefer_persistent_tun,
        bool en) -> void;

    struct DesktopCallbacksContext {
        nexus_ui::AppWindow& ui;
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui;
        desktop::AsyncWorker& worker;
        desktop::AsyncWorker& probe_worker;
        desktop::CoreSupervisor& supervisor;
        desktop::HttpControlClient& http_ctrl;
        desktop::ClientDatabase* client_db;
        WorkspaceUiContext& ws_ctx;
        std::filesystem::path const& config_path;
        std::vector<desktop::OutboundGroupSnapshot>& cached_groups;
        std::unordered_set<std::string>& pinned_members;
        MemberModelPipeline& member_models;
        ConnectionsModelPipeline& conn_models;
        LogsModelPipeline& log_models;
        std::deque<desktop::LogEntrySnapshot>& cached_logs;
        std::mutex& logs_mu;
        std::atomic<std::uint64_t>& last_log_seq;
        std::function<void()> sync_tray;
        std::stop_source& probe_stop;
    };

    auto make_tray_callbacks(
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui,
        bool& window_visible,
        std::function<void()>& sync_tray,
        std::function<void()>& on_window_shown,
        std::function<void()>& on_window_hidden,
        std::atomic<bool>& quit_once) -> desktop::TrayCallbacks;

    // Schedule each read from the UI event loop. The worker remains available between reads.
    using OperationCallback = std::function<void(desktop::HttpReply)>;

    auto follow_operation(DesktopCallbacksContext& ctx, desktop::HttpReply reply,
                          OperationCallback done, std::uint64_t expected = 0, int remaining = 120,
                          std::stop_token stop = {}) -> void;
    auto bind_secondary_callbacks(DesktopCallbacksContext& ctx) -> void;

    struct LiveInspectController {
        nexus_ui::AppWindow& ui;
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui;
        desktop::AsyncWorker& worker;
        desktop::AsyncWorker& probe_worker;
        desktop::CoreSupervisor& supervisor;
        desktop::HttpControlClient& http_ctrl;
        desktop::TrayController& tray;
        std::vector<desktop::OutboundGroupSnapshot>& cached_groups;
        std::unordered_set<std::string>& pinned_members;
        MemberModelPipeline& member_models;
        ConnectionsModelPipeline& conn_models;
        LogsModelPipeline& log_models;
        RateTracker& rate_tracker;
        std::deque<desktop::LogEntrySnapshot>& cached_logs;
        std::mutex& logs_mu;
        std::atomic<std::uint64_t>& last_log_seq;
        std::function<void()>& sync_tray;
        std::function<void(std::uint64_t, std::uint64_t)> on_traffic_totals;
        std::function<void(std::vector<desktop::OutboundGroupSnapshot> const&, std::optional<desktop::ModeSnapshot> const&)> on_groups_synced;

        std::vector<desktop::RuleEntrySnapshot> cached_rules;
        std::shared_ptr<slint::VectorModel<nexus_ui::LiveRuleRow>> rules_model =
            std::make_shared<slint::VectorModel<nexus_ui::LiveRuleRow>>();
        std::shared_ptr<slint::VectorModel<nexus_ui::DnsAnswerRow>> dns_answers_model =
            std::make_shared<slint::VectorModel<nexus_ui::DnsAnswerRow>>();

        // The UI owns stream state. One serial worker owns the socket and
        // finishes a cancelled request before opening its replacement.
        std::stop_source stream_stop, probe_stop;
        std::unique_ptr<desktop::AsyncWorker> stream_worker;
        bool stream_active = false, ws_connected = false;
        std::chrono::steady_clock::time_point retry_at{};
        std::chrono::seconds backoff{1};
        std::atomic<std::uint64_t> last_endpoint_gen{0};
        std::atomic<std::uint64_t> last_ctrl_gen{0};
        std::atomic<bool> logs_stream_enabled{true};
        std::atomic<bool> connections_live{false};
        std::atomic<std::uint64_t> dns_seq{0};
        auto probe_members(std::vector<std::string> names) -> void;

        ~LiveInspectController() { shutdown(); }

        auto shutdown() -> void;
        [[nodiscard]] auto ws_live() const noexcept -> bool {
            return ws_connected;
        }

        auto reset_ws_fallback() -> void;
        auto refresh_groups_and_mode_async(bool want_rules, std::stop_token stop) -> void;
        auto ingest_live_log(desktop::LogEntrySnapshot entry, std::stop_token stop) -> void;
        auto apply_rules_filter(std::string_view query) -> void;
        auto stop_log_stream() -> void;
        auto cancel_probes() -> void;
        auto sync_log_stream(bool core_up) -> void;
        auto bind() -> void;
    };

    struct CommandPaletteController {
        nexus_ui::AppWindow& ui;
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui;
        desktop::AsyncWorker& probe_worker;
        desktop::CoreSupervisor& supervisor;
        desktop::HttpControlClient& http_ctrl;
        WorkspaceUiContext& ws_ctx;
        std::filesystem::path const& config_path;
        std::vector<desktop::OutboundGroupSnapshot>& cached_groups;
        std::function<void()> const& persist_prefs;

        std::shared_ptr<slint::VectorModel<nexus_ui::PaletteItem>> model =
            std::make_shared<slint::VectorModel<nexus_ui::PaletteItem>>();
        std::atomic<std::uint64_t> diag_seq{0};
        static auto latency_tone(int ms, std::string_view state) -> std::string_view;
        auto build_items(std::string_view raw_query) -> std::vector<nexus_ui::PaletteItem>;
        auto refresh_list(std::string_view q) -> void;
        auto run_domain_diag(std::string_view raw_query) -> void;
        auto bind() -> void;
    };
}
