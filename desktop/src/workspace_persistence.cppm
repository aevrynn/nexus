export module desktop.workspace_persistence;

import std;
import desktop.client_db;
import desktop.desktop_host_config;
import desktop.telemetry_store;
import desktop.workspace_models;

export namespace desktop_ui_helpers {
    auto try_commit_workspace_change(
        desktop::ClientDatabase* db,
        desktop::WorkspaceDocument& doc,
        desktop::WorkspaceDocument candidate,
        std::string* error_out = nullptr) -> bool;
    auto try_commit_host_change(
        desktop::ClientDatabase* db,
        std::filesystem::path const& secrets_dir,
        desktop::DesktopHostConfig& host,
        desktop::DesktopHostConfig candidate,
        std::string* error_out = nullptr,
        std::atomic<bool> const* host_transition_busy = nullptr) -> bool;
    auto try_commit_pull_state(
        desktop::ClientDatabase* db,
        std::filesystem::path const& secrets_dir,
        desktop::WorkspaceDocument& doc,
        desktop::DesktopHostConfig& host,
        desktop::TelemetryStoreData& telemetry,
        desktop::WorkspaceDocument next_doc,
        desktop::DesktopHostConfig next_host,
        desktop::TelemetryStoreData next_telemetry,
        std::string* error_out = nullptr,
        std::atomic<bool> const* host_transition_busy = nullptr) -> bool;

    struct TunRollbackResult {
        bool host_restored = true;
        bool config_restored = true;
    };

    auto rollback_tun_host_and_config(
        desktop::ClientDatabase* db,
        std::filesystem::path const& secrets_dir,
        desktop::DesktopHostConfig const& prev_host,
        std::filesystem::path const& config_path,
        std::string_view prev_cfg,
        std::function<bool(std::filesystem::path const&, std::string_view)> const& write_cfg) -> TunRollbackResult;
    auto append_tun_rollback_notice(std::string& msg, TunRollbackResult const& rb, bool en) -> void;

    struct ScopedBusyGuards {
        std::atomic<bool>* lifecycle_busy = nullptr;
        std::atomic<bool>* host_transition_busy = nullptr;

        ScopedBusyGuards() = default;
        explicit ScopedBusyGuards(
            std::atomic<bool>* lifecycle,
            std::atomic<bool>* host_transition = nullptr) noexcept
            : lifecycle_busy(lifecycle), host_transition_busy(host_transition) {}
        ScopedBusyGuards(ScopedBusyGuards const&) = delete;
        auto operator=(ScopedBusyGuards const&) -> ScopedBusyGuards& = delete;
        ScopedBusyGuards(ScopedBusyGuards&& o) noexcept
            : lifecycle_busy(std::exchange(o.lifecycle_busy, nullptr)),
              host_transition_busy(std::exchange(o.host_transition_busy, nullptr)) {}
        auto operator=(ScopedBusyGuards&& o) noexcept -> ScopedBusyGuards& {
            if (this != &o) {
                release();
                lifecycle_busy = std::exchange(o.lifecycle_busy, nullptr);
                host_transition_busy = std::exchange(o.host_transition_busy, nullptr);
            }
            return *this;
        }
        ~ScopedBusyGuards() { release(); }

        auto dismiss() noexcept -> void {
            lifecycle_busy = nullptr;
            host_transition_busy = nullptr;
        }

        auto release() noexcept -> void {
            if (auto* p = std::exchange(lifecycle_busy, nullptr)) {
                p->store(false, std::memory_order_release);
            }
            if (auto* p = std::exchange(host_transition_busy, nullptr)) {
                p->store(false, std::memory_order_release);
            }
        }
    };

    struct DeferredRecomposeRequest {
        std::string target_id;
        bool reset_mode_rule = false;
    };

    struct DeferredRecomposeState {
        bool pending = false;
        std::string target_id;
        bool reset_mode_rule = false;

        auto schedule(std::string next_target_id, bool next_reset_mode_rule) -> void {
            pending = true;
            target_id = std::move(next_target_id);
            reset_mode_rule = reset_mode_rule || next_reset_mode_rule;
        }

        auto take() -> std::optional<DeferredRecomposeRequest> {
            if (!pending) return std::nullopt;
            DeferredRecomposeRequest req{std::move(target_id), reset_mode_rule};
            pending = false;
            target_id.clear();
            reset_mode_rule = false;
            return req;
        }
    };

    struct TunTransitionPhase {
        bool host_persisted = false;
        bool config_written = false;
        bool core_stopped = false;
    };

    struct TunExceptionRecoveryResult {
        TunRollbackResult rollback{};
        bool recovery_attempted = false;
        bool core_recovered = false;
    };

    template <typename WriteCfgFn, typename RestartCoreFn>
    auto rollback_tun_on_exception(
        TunTransitionPhase const& phase,
        desktop::ClientDatabase* db,
        std::filesystem::path const& secrets_dir,
        desktop::DesktopHostConfig const& prev_host,
        std::filesystem::path const& config_path,
        std::string_view prev_cfg,
        WriteCfgFn&& write_cfg,
        RestartCoreFn&& restart_core) noexcept -> TunExceptionRecoveryResult {
        TunExceptionRecoveryResult out{};
        try {
            if (phase.host_persisted) {
                out.rollback.host_restored = db && desktop::save_host_config_to_db(*db, secrets_dir, prev_host);
            }
            if (phase.config_written && !prev_cfg.empty()) {
                out.rollback.config_restored = write_cfg(config_path, prev_cfg);
            }
            if (phase.core_stopped) {
                out.recovery_attempted = true;
                out.core_recovered = out.rollback.config_restored && restart_core();
            }
        } catch (...) {
            if (phase.host_persisted) out.rollback.host_restored = false;
            if (phase.config_written && !prev_cfg.empty()) out.rollback.config_restored = false;
            if (phase.core_stopped) {
                out.recovery_attempted = true;
                out.core_recovered = false;
            }
        }
        return out;
    }

    auto append_tun_recovery_notice(std::string& msg, TunExceptionRecoveryResult const& rec, bool en) -> void;
}
