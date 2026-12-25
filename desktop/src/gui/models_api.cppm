module desktop.window:models;

import std;
import desktop.bridge;
import desktop.slint;

namespace desktop_ui_helpers {
    auto write_file_atomic(std::filesystem::path const& path, std::string const& text) -> bool;
    auto tr(bool en, std::string_view zh, std::string_view en_s) -> std::string;
    auto format_bytes_human(std::uint64_t b) -> std::string;
    auto format_uptime(std::chrono::seconds elapsed) -> std::string;

    struct RateTracker {
        static constexpr std::size_t kSlots = 60;
        static constexpr std::size_t kHistory = kSlots + kWaveRadius + 1;
        using Clock = std::chrono::steady_clock;
        bool has_prev = false;
        std::uint64_t prev_up = 0, prev_down = 0;
        Clock::time_point prev_ts{};
        std::vector<double> down_kib_s, up_kib_s;

        struct Update {
            SplitRate up, down;
        };

        auto wave() const -> DualWavePaths {
            return build_dual_speed_wave_paths(down_kib_s, up_kib_s, kSlots, 8.0, 560.0, 172.0);
        }

        auto reset() -> void;
        auto record(std::uint64_t up_bytes, std::uint64_t down_bytes) -> Update;
    };

    auto format_logs_snapshot(std::deque<desktop::LogEntrySnapshot> const& entries) -> std::string;
    auto config_has_tun_inbound(std::string_view cfg_text) noexcept -> bool;
    auto validate_draft_config(
        std::filesystem::path const& cfg_dir,
        desktop::CoreSupervisor const& supervisor,
        std::string const& payload,
        bool is_en) -> desktop::ValidationResult;

    struct StartPrepResult {
        bool ok = false;
        std::string composed_text;
        std::string error_message;
        ControlConfigParsed control;
    };

    auto parse_host_control_config(desktop::DesktopHostConfig const& host) -> ControlConfigParsed;
    auto sanitize_http_error(int status_code, std::string_view body, bool en) -> std::string;
    auto prepare_config_before_start(
        std::filesystem::path const& cfg_dir,
        std::filesystem::path const& config_path,
        desktop::CoreSupervisor const& supervisor,
        std::string composed_text,
        bool is_en) -> StartPrepResult;
    auto apply_tun_probe_to_ui(nexus_ui::AppWindow& ui, desktop::TunPrivilegeProbe const& p) -> void;
    auto resolve_tun_elevation_for_start(
        std::filesystem::path const& binary_path,
        std::filesystem::path const& config_path,
        std::filesystem::path const& workdir,
        bool prefer_persistent,
        bool en,
        desktop::CoreStartOptions& out_opts,
        desktop::TunPrivilegeProbe& out_probe) -> desktop::ElevationResult;
    auto lower_ascii(std::string_view s) -> std::string;

    template <typename T>
    auto sync_vector_model(slint::VectorModel<T>& model, std::vector<T> const& next) -> void {
        auto const cur_n = model.row_count();
        auto const next_n = next.size();
        auto const common = std::min(cur_n, next_n);
        for (std::size_t i = 0; i < common; ++i) {
            if constexpr (requires(T const& a, T const& b) { a == b; }) {
                if (auto cur = model.row_data(i); cur && *cur == next[i]) continue;
            }
            model.set_row_data(i, next[i]);
        }
        for (std::size_t i = common; i < next_n; ++i) model.push_back(next[i]);
        for (std::size_t i = cur_n; i > next_n; --i) model.erase(i - 1);
    }

    // Slint 1.19 live FilterModel + SortModel pipeline for proxy group members
    struct MemberModelPipeline {
        desktop::OutboundLabels labels;
        std::shared_ptr<slint::VectorModel<nexus_ui::OutboundMemberItem>> raw =
            std::make_shared<slint::VectorModel<nexus_ui::OutboundMemberItem>>();
        std::shared_ptr<std::string> filter_lc = std::make_shared<std::string>();
        std::shared_ptr<std::string> sort_mode = std::make_shared<std::string>("default");
        std::shared_ptr<bool> pinned_only = std::make_shared<bool>(false);
        std::shared_ptr<bool> hide_timeout = std::make_shared<bool>(false);
        std::shared_ptr<slint::FilterModel<nexus_ui::OutboundMemberItem>> filtered;
        std::shared_ptr<slint::SortModel<nexus_ui::OutboundMemberItem>> sorted;

        MemberModelPipeline();
        auto replace(std::vector<nexus_ui::OutboundMemberItem> const& items, std::string_view filter, std::string_view sort) -> void;
        auto set_filter(std::string_view filter) -> void;
        auto set_pinned_only(bool value) -> void { if (std::exchange(*pinned_only, value) != value) filtered->reset(); }
        auto set_sort(std::string_view sort) -> void { *sort_mode = sort.empty() ? "default" : std::string(sort); sorted->reset(); }
        auto set_hide_timeout(bool hide) -> void { *hide_timeout = hide; filtered->reset(); }
    };

    auto format_connection_detail(desktop::ActiveConnectionSnapshot const& c, bool is_en = false) -> std::string;

    struct ConnectionCounts {
        std::vector<std::uint64_t> closable_ids;
        int filtered_udp = 0, filtered_direct = 0;
    };

    struct ConnectionsModelPipeline {
        std::shared_ptr<slint::VectorModel<nexus_ui::ActiveConnectionItem>> model =
            std::make_shared<slint::VectorModel<nexus_ui::ActiveConnectionItem>>();
        std::vector<desktop::ActiveConnectionSnapshot> raw;
        std::string filter;
        int route_filter = 0;
        std::uint64_t selected_id = 0;
        ConnectionCounts counts;
        struct ClosePlan {
            bool all;
            std::vector<std::uint64_t> ids;
        };
        std::optional<ClosePlan> pending_close;

        auto sync_selected_to_ui(nexus_ui::AppWindow& ui) const -> void;
        auto apply() -> void;
        auto replace(std::vector<desktop::ActiveConnectionSnapshot> next) -> void;
        auto set_filter(std::string q) -> void { if (filter != q) { filter = std::move(q); apply(); } }
        auto set_route_filter(int rf) -> void { if (route_filter != rf) { route_filter = rf; apply(); } }
        auto clear() -> void { pending_close.reset(); raw.clear(); selected_id = 0; apply(); }
    };

    struct LogsModelPipeline {
        static constexpr std::size_t kMaxLogs = 400;
        std::shared_ptr<slint::VectorModel<nexus_ui::LogLineItem>> model =
            std::make_shared<slint::VectorModel<nexus_ui::LogLineItem>>();
        std::deque<desktop::LogEntrySnapshot> raw;
        std::string sev_filter = "all";
        std::string domain_filter = "all";
        std::string search_lc;
        [[nodiscard]] auto matches(desktop::LogEntrySnapshot const& e) const -> bool;
        auto apply() -> void;
        auto replace(std::vector<desktop::LogEntrySnapshot> entries) -> void;
        auto append_live(desktop::LogEntrySnapshot entry) -> void;
        auto set_sev_filter(std::string sev) -> void { sev_filter = std::move(sev); apply(); }
        auto set_domain_filter(std::string dom) -> void { domain_filter = std::move(dom); apply(); }
        auto set_search(std::string_view q) -> void { search_lc = lower_ascii(q); apply(); }
        auto clear() -> void { raw.clear(); sync_vector_model(*model, {}); }
    };

    auto extract_group_pins(
        std::string_view group_tag,
        std::unordered_set<std::string> const* pinned_members) -> std::unordered_set<std::string>;
    auto build_proxy_env_from_inbounds(desktop::CoexistingInbounds const& inb) -> std::string;
    auto build_tray_snapshot(
        nexus_ui::AppWindow const& ui,
        desktop::CoreSupervisor const& supervisor,
        std::vector<desktop::OutboundGroupSnapshot> const& cached_groups,
        std::unordered_set<std::string> const& pinned_members,
        desktop::WorkspaceDocument const& workspace_doc,
        desktop::OutboundLabels const& labels,
        std::string_view active_outbound_id,
        desktop::CoexistingInbounds const& inbounds,
        bool window_visible,
        bool is_en) -> desktop::TraySnapshot;
    auto apply_prefs_to_ui(nexus_ui::AppWindow& ui, desktop::UiPrefs const& p, std::string const& sys_locale) -> void;
    auto capture_prefs_from_ui(nexus_ui::AppWindow const& ui) -> desktop::UiPrefs;

    template <class Fn>
    auto on_ui_thread(slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui, Fn&& fn) -> void {
        slint::invoke_from_event_loop([weak_ui = std::move(weak_ui), fn = std::forward<Fn>(fn)]() mutable {
            if (auto strong = weak_ui.lock()) fn(*strong);
        });
    }

    auto is_en_ui(nexus_ui::AppWindow const& ui) -> bool;
    auto read_inbounds_from_ui(nexus_ui::AppWindow const& ui) -> desktop::CoexistingInbounds;
    auto recover_window_position(auto& win) -> void {
        if constexpr (requires { win.win32_hwnd(); }) {
            desktop::recover_win32_window_position(win.win32_hwnd());
        }
    }

    auto show_main_window(nexus_ui::AppWindow& ui) -> void;
    auto setup_native_window_blur(
        nexus_ui::AppWindow& ui,
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui,
        std::shared_ptr<desktop::WindowBlurController> blur) -> void;
    auto effective_node_latency(desktop::OutboundMemberSnapshot const& m) -> int;
    auto apply_reload_status_to_ui(nexus_ui::AppWindow& ui, desktop::ReloadResult const& r) -> void;
    auto clear_runtime_health_ui(nexus_ui::AppWindow& ui) -> void;
    auto refresh_speed_wave(nexus_ui::AppWindow& ui, RateTracker const& tracker) -> void;
    auto apply_metrics_to_ui(
        nexus_ui::AppWindow& ui,
        desktop::MetricsSnapshot const& m,
        RateTracker& tracker) -> void;
    auto clear_telemetry_ui(nexus_ui::AppWindow& ui) -> void;
    auto push_toast(nexus_ui::AppWindow const& ui, std::string const& msg, std::string_view tone = "info") -> void;
    auto push_group_snapshot_to_ui(
        nexus_ui::AppWindow& ui,
        std::vector<desktop::OutboundGroupSnapshot>& cached_groups,
        std::vector<desktop::OutboundGroupSnapshot> snapshot,
        std::string active_tag,
        MemberModelPipeline& member_models,
        std::string_view member_filter = {},
        std::string_view sort_mode = "default",
        std::unordered_set<std::string> const* pinned_members = nullptr) -> void;
    auto sync_tray_state(
        desktop::TrayController& tray,
        desktop::CoreSupervisor const& supervisor,
        nexus_ui::AppWindow& ui,
        std::vector<desktop::OutboundGroupSnapshot> const& cached_groups,
        std::unordered_set<std::string> const& pinned_members,
        desktop::WorkspaceDocument const& workspace_doc,
        desktop::OutboundLabels const& labels,
        std::string_view active_outbound_id,
        bool window_visible) -> void;
    auto apply_mode_snapshot(nexus_ui::AppWindow& ui, std::optional<desktop::ModeSnapshot> const& snapshot) -> void;
    auto poll_telemetry_async(
        slint::ComponentWeakHandle<nexus_ui::AppWindow> weak_ui,
        desktop::AsyncWorker& worker,
        desktop::HttpControlClient const& http_ctrl,
        std::vector<desktop::OutboundGroupSnapshot>& cached_groups,
        std::unordered_set<std::string> const& pinned_members,
        MemberModelPipeline& member_models,
        RateTracker& rate_tracker,
        std::atomic<bool>& in_flight,
        bool refresh_groups_too,
        std::function<void()> on_tray_sync = {},
        std::function<void(std::uint64_t, std::uint64_t)> on_traffic_totals = {},
        std::function<void(std::vector<desktop::OutboundGroupSnapshot> const&, std::optional<desktop::ModeSnapshot> const&)> on_groups_synced = {}) -> void;
}
