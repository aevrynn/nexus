export module desktop.core_supervisor;

import std;
import desktop.http_control;

namespace desktop::sup_os {
    struct ChildHandle {
        std::uintptr_t process_handle = 0;
        std::uintptr_t job_handle = 0;
        std::int64_t pid = -1;
        std::int64_t signal_pid = -1;
        std::uint32_t elevated_uid = 0;
        bool elevated_session = false;
        std::filesystem::path elevated_canon_bin;
        std::string elevated_config_path;
    };

    struct ChildLaunchResult {
        bool ok = false;
        bool cancelled = false;
        ChildHandle handle{};
        std::string error;
    };
}

export namespace desktop {
    struct ValidationResult {
        bool ok = false;
        std::string message;
    };

    struct CoreStartOptions {
        bool elevate_session = false;
        bool use_persistent_helper = false;
        std::filesystem::path data_dir;
        std::filesystem::path log_dir;
    };

    [[nodiscard]] auto current_process_id() noexcept -> std::uint64_t;
    [[nodiscard]] auto current_process_memory_bytes() noexcept -> std::uint64_t;

    // Supervises a local Nexus core child process (unprivileged or session-elevated)
    // and executes offline `nexus check --config` validation before hot reload.
    class CoreSupervisor {
        std::filesystem::path binary_;
        std::filesystem::path const service_config_;
        bool attached_ = false;
        std::mutex lifecycle_mu_;
        mutable std::mutex state_mu_;
        bool stopping_ = false;
        mutable bool persistent_helper_active_ = false;
        mutable bool helper_cached_running_ = false;
        mutable std::chrono::steady_clock::time_point helper_last_checked_{};
        bool last_start_cancelled_ = false;
        mutable std::string last_error_;
        std::filesystem::path startup_log_;
        std::filesystem::path data_dir_;
        std::filesystem::path log_dir_;
        mutable sup_os::ChildHandle child_{};

    public:
        explicit CoreSupervisor(std::filesystem::path binary, std::filesystem::path service_config = {});
        [[nodiscard]] auto external(this CoreSupervisor const& self) noexcept -> bool { return !self.service_config_.empty(); }
        [[nodiscard]] auto attach(this CoreSupervisor& self, HttpControlClient& control) -> std::expected<void, std::string>;
        ~CoreSupervisor();
        CoreSupervisor(CoreSupervisor const&) = delete;
        auto operator=(CoreSupervisor const&) -> CoreSupervisor& = delete;

        [[nodiscard]] auto running(this CoreSupervisor const& self) noexcept -> bool;
        [[nodiscard]] auto memory_bytes(this CoreSupervisor const& self) noexcept -> std::uint64_t;
        [[nodiscard]] auto elevated_session(this CoreSupervisor const& self) noexcept -> bool;
        [[nodiscard]] auto using_persistent_helper(this CoreSupervisor const& self) noexcept -> bool;
        [[nodiscard]] auto last_start_cancelled(this CoreSupervisor const& self) noexcept -> bool;
        [[nodiscard]] auto binary_path(this CoreSupervisor const& self) noexcept -> std::filesystem::path const&;
        auto set_binary_path(this CoreSupervisor& self, std::filesystem::path binary) -> void;
        auto set_runtime_dirs(this CoreSupervisor& self, std::filesystem::path data_dir, std::filesystem::path log_dir) -> void;
        [[nodiscard]] auto start(
            this CoreSupervisor& self,
            std::filesystem::path const& config_path,
            CoreStartOptions opts = {}) -> bool;
        auto stop(this CoreSupervisor& self) -> void;
        [[nodiscard]] auto last_error(this CoreSupervisor const& self) -> std::string;

        [[nodiscard]] auto validate_config(
            this CoreSupervisor const& self,
            std::filesystem::path const& config_path) -> ValidationResult;
    };
}

namespace desktop::sup_os {
    [[nodiscard]] auto query_self_pid() noexcept -> std::uint64_t;
    [[nodiscard]] auto query_self_memory_bytes() noexcept -> std::uint64_t;
    [[nodiscard]] auto has_live_child(ChildHandle const& h) noexcept -> bool;
    [[nodiscard]] auto poll_child_running(ChildHandle& h, std::filesystem::path const& startup_log, std::string& out_error) noexcept -> bool;
    [[nodiscard]] auto child_process_id(ChildHandle const& h) noexcept -> std::uint64_t;
    [[nodiscard]] auto child_memory_bytes(ChildHandle const& h) noexcept -> std::uint64_t;
    [[nodiscard]] auto launch_child(
        std::filesystem::path const& binary,
        std::filesystem::path const& config_path,
        std::filesystem::path const& workdir,
        bool has_dir,
        std::filesystem::path const& log_path,
        bool elevate_session) -> ChildLaunchResult;
    [[nodiscard]] auto stop_child(ChildHandle const& h) -> std::string;
}
