module;

#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

module desktop.core_supervisor;

import std;
import desktop.posix_process;

#include "core_supervisor_posix_common.hpp"

namespace desktop::sup_os {
    auto query_self_pid() noexcept -> std::uint64_t { return static_cast<std::uint64_t>(::getpid()); }
    auto query_self_memory_bytes() noexcept -> std::uint64_t { return 0; }
    auto has_live_child(ChildHandle const& h) noexcept -> bool { return h.pid > 0; }

    auto poll_child_running(ChildHandle& h, std::filesystem::path const& startup_log, std::string& out_error) noexcept -> bool {
        return sup_posix::poll_waitpid_child(h, startup_log, out_error);
    }

    auto child_process_id(ChildHandle const& h) noexcept -> std::uint64_t {
        std::int64_t p = h.signal_pid > 0 ? h.signal_pid : h.pid;
        return p > 0 ? static_cast<std::uint64_t>(p) : 0;
    }

    auto child_memory_bytes(ChildHandle const&) noexcept -> std::uint64_t { return 0; }

    auto launch_child(
        std::filesystem::path const& binary,
        std::filesystem::path const& config_path,
        std::filesystem::path const& workdir,
        bool has_dir,
        std::filesystem::path const& log_path,
        bool elevate_session) -> ChildLaunchResult {
        if (elevate_session) {
            return {false, false, {}, "Session-only elevation unsupported on this platform"};
        }
        return sup_posix::spawn_unprivileged_posix(binary, config_path, workdir, has_dir, log_path, [] {});
    }

    auto stop_child(ChildHandle const& h) -> std::string {
        sup_posix::stop_posix_process(h, [](pid_t, ChildHandle const&) { return true; });
        return {};
    }

    auto run_core_capture(
        std::vector<std::string> const& args,
        std::string_view ok_fallback,
        std::string_view fail_fallback) -> ValidationResult {
        return sup_posix::run_capture_posix(args, ok_fallback, fail_fallback);
    }
}
