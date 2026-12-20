module;

#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <libproc.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

module desktop.core_supervisor;

import std;
import desktop.posix_process;
import desktop.os;
import desktop.tun_helper_protocol;

#include "core_supervisor_posix_common.hpp"

namespace desktop::sup_os {
    namespace {
        auto query_macos_phys_footprint_bytes(pid_t pid) noexcept -> std::uint64_t {
            if (pid <= 0) return 0;
            rusage_info_v2 rusage{};
            if (::proc_pid_rusage(pid, RUSAGE_INFO_V2, reinterpret_cast<rusage_info_t*>(&rusage)) == 0) {
                return static_cast<std::uint64_t>(rusage.ri_phys_footprint);
            }
            return 0;
        }

        auto macos_pid_matches_binary(pid_t pid, std::filesystem::path const& canonical_bin) -> bool {
            if (pid <= 0 || canonical_bin.empty()) return false;
            char pathbuf[PROC_PIDPATHINFO_MAXSIZE]{};
            if (::proc_pidpath(pid, pathbuf, sizeof(pathbuf)) <= 0) return false;
            std::error_code ec;
            auto live = std::filesystem::weakly_canonical(std::filesystem::path(pathbuf), ec);
            if (ec || live.empty()) live = std::filesystem::path(pathbuf);
            if (live == canonical_bin) return true;
            ec.clear();
            return std::filesystem::equivalent(live, canonical_bin, ec) && !ec;
        }

        auto start_elevated_macos(
            std::filesystem::path const& binary,
            std::filesystem::path const& config_path,
            std::filesystem::path const& workdir,
            bool has_dir) -> ChildLaunchResult {
            ChildLaunchResult out{};
            std::error_code ec;
            auto canon_bin = std::filesystem::weakly_canonical(binary, ec);
            if (ec || canon_bin.empty()) canon_bin = binary;

            auto q_bin = quote_posix_sh_arg(canon_bin.string());
            auto q_cfg = quote_posix_sh_arg(config_path.string());
            if (!q_bin || !q_cfg) { out.error = "Invalid characters in launch path"; return out; }

            std::string sh = *q_bin;
            if (has_dir) {
                auto q_wd = quote_posix_sh_arg(workdir.string());
                if (!q_wd) { out.error = "Invalid characters in workdir path"; return out; }
                sh += " -D " + *q_wd;
            }
            sh += " run --config " + *q_cfg + " >/dev/null 2>&1 </dev/null & echo $!";
            auto esc = escape_applescript_string(sh);
            if (!esc) { out.error = esc.error(); return out; }

            auto const exec = os::run_execv_capture_combined({"/usr/bin/osascript", "-e",
                std::format("do shell script \"{}\" with administrator privileges", *esc)});
            if (!exec.launched) { out.error = "Failed to launch osascript"; return out; }
            if (exec.exit_code != 0) {
                if (exec.output.contains("-128") || exec.output.contains("User canceled") || exec.output.contains("User cancelled")) {
                    out.cancelled = true;
                    out.error = "macOS administrator authorization cancelled";
                } else {
                    out.error = exec.output.empty() ? std::format("osascript failed (exit {})", exec.exit_code) : exec.output;
                }
                return out;
            }
            std::string_view sv(exec.output);
            while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) sv.remove_prefix(1);
            while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) sv.remove_suffix(1);
            long parsed_pid = 0;
            auto [ptr, pec] = std::from_chars(sv.data(), sv.data() + sv.size(), parsed_pid, 10);
            if (pec != std::errc{} || ptr != sv.data() + sv.size() || parsed_pid <= 0 || parsed_pid > std::numeric_limits<pid_t>::max()) {
                out.error = "Failed to capture elevated macOS core PID";
                return out;
            }
            auto const pid = static_cast<pid_t>(parsed_pid);
            posix::ChildExitWaiter watcher(pid);
            auto const exited = watcher.exit_event_until(posix::Clock::now() + std::chrono::milliseconds(200));
            if (exited.value_or(false) || !macos_pid_matches_binary(pid, canon_bin)) {
                out.error = "Elevated core exited immediately after launch";
                return out;
            }
            out.ok = true;
            out.handle.pid = static_cast<std::int64_t>(parsed_pid);
            out.handle.signal_pid = static_cast<std::int64_t>(parsed_pid);
            out.handle.elevated_canon_bin = std::move(canon_bin);
            out.handle.elevated_session = true;
            return out;
        }

        auto stop_elevated_macos(pid_t pid, std::filesystem::path const& canonical_bin) -> void {
            if (!macos_pid_matches_binary(pid, canonical_bin)) return;
            posix::ChildExitWaiter watcher(pid);
            if (::kill(pid, SIGTERM) == 0) {
                auto const exited = watcher.exit_event_until(posix::Clock::now() + std::chrono::milliseconds(1500));
                if (exited && !*exited && macos_pid_matches_binary(pid, canonical_bin)) (void)::kill(pid, SIGKILL);
                return;
            }
            if (!macos_pid_matches_binary(pid, canonical_bin)) return;
            auto pid_str = std::to_string(static_cast<long>(pid));
            std::array<std::string_view, 3> kill_argv{"/bin/kill", "-TERM", pid_str};
            if (auto script = build_macos_osascript_admin_script(kill_argv)) {
                (void)os::run_execv_capture_combined({"/usr/bin/osascript", "-e", *script});
            }
        }
    }

    auto query_self_pid() noexcept -> std::uint64_t { return static_cast<std::uint64_t>(::getpid()); }

    auto query_self_memory_bytes() noexcept -> std::uint64_t {
        return query_macos_phys_footprint_bytes(::getpid());
    }

    auto has_live_child(ChildHandle const& h) noexcept -> bool { return h.pid > 0; }

    auto poll_child_running(ChildHandle& h, std::filesystem::path const& startup_log, std::string& out_error) noexcept -> bool {
        if (h.pid <= 0) return false;
        if (h.elevated_session) {
            try {
                if (macos_pid_matches_binary(static_cast<pid_t>(h.pid), h.elevated_canon_bin)) return true;
            } catch (...) {}
            h.pid = -1;
            h.signal_pid = -1;
            h.elevated_canon_bin.clear();
            h.elevated_session = false;
            return false;
        }
        return sup_posix::poll_waitpid_child(h, startup_log, out_error);
    }

    auto child_process_id(ChildHandle const& h) noexcept -> std::uint64_t {
        std::int64_t p = h.signal_pid > 0 ? h.signal_pid : h.pid;
        return p > 0 ? static_cast<std::uint64_t>(p) : 0;
    }

    auto child_memory_bytes(ChildHandle const& h) noexcept -> std::uint64_t {
        std::uint64_t const pid = child_process_id(h);
        return pid == 0 ? 0 : query_macos_phys_footprint_bytes(static_cast<pid_t>(pid));
    }

    auto launch_child(
        std::filesystem::path const& binary,
        std::filesystem::path const& config_path,
        std::filesystem::path const& workdir,
        bool has_dir,
        std::filesystem::path const& log_path,
        bool elevate_session) -> ChildLaunchResult {
        if (elevate_session) return start_elevated_macos(binary, config_path, workdir, has_dir);
        return sup_posix::spawn_unprivileged_posix(binary, config_path, workdir, has_dir, log_path, [] {});
    }

    auto stop_child(ChildHandle const& h) -> std::string {
        if (h.elevated_session) {
            stop_elevated_macos(static_cast<pid_t>(h.pid), h.elevated_canon_bin);
        } else {
            sup_posix::stop_posix_process(h, [](pid_t, ChildHandle const&) { return true; });
        }
        return {};
    }

    auto run_core_capture(
        std::vector<std::string> const& args,
        std::string_view ok_fallback,
        std::string_view fail_fallback) -> ValidationResult {
        return sup_posix::run_capture_posix(args, ok_fallback, fail_fallback);
    }
}
