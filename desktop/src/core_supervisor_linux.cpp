module;

#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

module desktop.core_supervisor;

import std;
import desktop.tun_privilege;

#include "core_supervisor_posix_common.hpp"

namespace desktop::sup_os {
    namespace {
        auto parse_smaps_rollup_kb_line(std::string_view line, std::string_view key, std::uint64_t& out_kb) noexcept -> bool {
            if (!line.starts_with(key)) return false;
            auto rest = line.substr(key.size());
            while (!rest.empty() && (rest.front() == ' ' || rest.front() == '\t')) rest.remove_prefix(1);
            std::uint64_t kb = 0;
            auto [ptr, ec] = std::from_chars(rest.data(), rest.data() + rest.size(), kb);
            if (ec == std::errc{} && (ptr == rest.data() + rest.size() || *ptr == ' ' || *ptr == '\t' || *ptr == '\r')) {
                out_kb = kb;
                return true;
            }
            return false;
        }

        auto parse_smaps_rollup_private_bytes(std::string_view sv) noexcept -> std::uint64_t {
            std::uint64_t private_dirty_kb = 0, swap_pss_kb = 0;
            bool has_private_dirty = false;
            std::size_t pos = 0;
            while (pos < sv.size()) {
                auto nl = sv.find('\n', pos);
                auto line = sv.substr(pos, nl == std::string_view::npos ? sv.size() - pos : nl - pos);
                if (!has_private_dirty && parse_smaps_rollup_kb_line(line, "Private_Dirty:", private_dirty_kb)) {
                    has_private_dirty = true;
                } else {
                    std::uint64_t sp = 0;
                    if (parse_smaps_rollup_kb_line(line, "SwapPss:", sp)) swap_pss_kb = sp;
                }
                if (nl == std::string_view::npos) break;
                pos = nl + 1;
            }
            if (!has_private_dirty) return 0;
            constexpr std::uint64_t kKiB = 1024;
            std::uint64_t const total_kb = (private_dirty_kb <= std::numeric_limits<std::uint64_t>::max() - swap_pss_kb)
                ? (private_dirty_kb + swap_pss_kb) : private_dirty_kb;
            return total_kb <= (std::numeric_limits<std::uint64_t>::max() / kKiB) ? (total_kb * kKiB) : 0;
        }

        auto read_proc_smaps_rollup_private_bytes(char const* smaps_path) noexcept -> std::uint64_t {
            if (!smaps_path || !*smaps_path) return 0;
            int fd = ::open(smaps_path, O_RDONLY | O_CLOEXEC);
            if (fd < 0) return 0;
            char buf[2048]{};
            std::size_t total = 0;
            while (total < sizeof(buf) - 1) {
                ssize_t n = ::read(fd, buf + total, sizeof(buf) - 1 - total);
                if (n < 0) { if (errno == EINTR) continue; total = 0; break; }
                if (n == 0) break;
                total += static_cast<std::size_t>(n);
            }
            ::close(fd);
            return total == 0 ? 0 : parse_smaps_rollup_private_bytes(std::string_view(buf, total));
        }

        auto read_proc_statm_rss_bytes(char const* statm_path) noexcept -> std::uint64_t {
            if (!statm_path || !*statm_path) return 0;
            int fd = ::open(statm_path, O_RDONLY | O_CLOEXEC);
            if (fd < 0) return 0;
            char buf[128]{};
            ssize_t n = 0;
            do { n = ::read(fd, buf, sizeof(buf) - 1); } while (n < 0 && errno == EINTR);
            ::close(fd);
            if (n <= 0) return 0;
            std::string_view sv(buf, static_cast<std::size_t>(n));
            auto sp1 = sv.find(' ');
            if (sp1 == std::string_view::npos) return 0;
            while (sp1 < sv.size() && sv[sp1] == ' ') ++sp1;
            auto sp2 = sv.find_first_of(" \t\r\n", sp1);
            auto rss_sv = sv.substr(sp1, sp2 == std::string_view::npos ? sv.size() - sp1 : sp2 - sp1);
            std::uint64_t rss_pages = 0;
            auto [ptr, ec] = std::from_chars(rss_sv.data(), rss_sv.data() + rss_sv.size(), rss_pages);
            if (ec != std::errc{} || ptr != rss_sv.data() + rss_sv.size()) return 0;
            long const page_size = ::sysconf(_SC_PAGESIZE);
            if (page_size <= 0) return 0;
            auto const page_u64 = static_cast<std::uint64_t>(page_size);
            if (rss_pages > std::numeric_limits<std::uint64_t>::max() / page_u64) return 0;
            return rss_pages * page_u64;
        }

        auto read_proc_memory_bytes(char const* smaps_path, char const* statm_path) noexcept -> std::uint64_t {
            if (auto const priv = read_proc_smaps_rollup_private_bytes(smaps_path); priv > 0) return priv;
            return read_proc_statm_rss_bytes(statm_path);
        }

        auto collect_direct_children(pid_t parent_pid) -> std::vector<pid_t> {
            std::vector<pid_t> kids;
            std::error_code ec;
            auto task_dir = std::filesystem::path(std::format("/proc/{}/task", static_cast<long>(parent_pid)));
            if (!std::filesystem::is_directory(task_dir, ec)) return kids;
            for (auto const& ent : std::filesystem::directory_iterator(task_dir, ec)) {
                if (ec) break;
                std::ifstream in(ent.path() / "children");
                long p = 0;
                while (in >> p) if (p > 0) kids.push_back(static_cast<pid_t>(p));
            }
            return kids;
        }

        auto read_proc_cmdline(std::filesystem::path const& proc_dir) -> std::string {
            std::ifstream in(proc_dir / "cmdline", std::ios::binary);
            if (!in) return {};
            std::string out;
            char buf[512];
            while (out.size() < 16384 && in.read(buf, sizeof(buf))) {
                out.append(buf, static_cast<std::size_t>(in.gcount()));
            }
            if (out.size() < 16384 && in.gcount() > 0) out.append(buf, static_cast<std::size_t>(in.gcount()));
            return out;
        }

        auto proc_matches_core(
            pid_t pid,
            uid_t expected_uid,
            std::filesystem::path const& canonical_bin,
            std::string_view expected_config) -> bool {
            if (pid <= 0 || canonical_bin.empty() || expected_config.empty()) return false;
            auto const proc_dir = std::filesystem::path(std::format("/proc/{}", static_cast<long>(pid)));
            struct stat st{};
            if (::stat(proc_dir.c_str(), &st) != 0 || st.st_uid != expected_uid) return false;
            auto const cmdline = read_proc_cmdline(proc_dir);
            if (!match_linux_cmdline_for_core(cmdline, canonical_bin.string(), expected_config)) return false;

            std::error_code ec;
            auto exe = std::filesystem::read_symlink(proc_dir / "exe", ec);
            if (!ec && !exe.empty()) {
                if (exe == canonical_bin) return true;
                auto exe_str = exe.string();
                if (exe_str.ends_with(" (deleted)")) {
                    exe_str.resize(exe_str.size() - 10);
                    if (exe_str == canonical_bin.string()) return true;
                }
                ec.clear();
                return std::filesystem::equivalent(exe, canonical_bin, ec) && !ec;
            }
            return true;
        }

        auto find_elevated_core_descendant(
            pid_t root_pid, uid_t expected_uid,
            std::filesystem::path const& canonical_bin, std::string_view expected_config) -> pid_t {
            auto level1 = collect_direct_children(root_pid);
            for (pid_t p : level1) if (proc_matches_core(p, expected_uid, canonical_bin, expected_config)) return p;
            for (pid_t p : level1) {
                for (pid_t g : collect_direct_children(p)) {
                    if (proc_matches_core(g, expected_uid, canonical_bin, expected_config)) return g;
                }
            }
            return -1;
        }

        auto reap_child_bounded(pid_t child, int& status, int polls = 20, int sleep_ms = 25) -> bool {
            for (int i = 0; i < polls; ++i) {
                pid_t res = ::waitpid(child, &status, WNOHANG);
                if (res == child || (res < 0 && errno == ECHILD)) return true;
                if (res < 0 && errno != EINTR) return false;
                std::this_thread::sleep_for(std::chrono::milliseconds(sleep_ms));
            }
            return false;
        }

        auto start_elevated_linux(
            std::filesystem::path const& binary,
            std::filesystem::path const& config_path,
            std::filesystem::path const& workdir,
            bool has_dir,
            std::filesystem::path const& log_path) -> ChildLaunchResult {
            ChildLaunchResult out{};
            auto const pkexec = resolve_privileged_executable_path("pkexec");
            auto const setpriv = resolve_privileged_executable_path("setpriv");
            if (!pkexec || !setpriv) {
                out.error = "pkexec or setpriv not found for session elevation";
                return out;
            }
            std::error_code canon_ec;
            auto canon_bin = std::filesystem::weakly_canonical(binary, canon_ec);
            if (canon_ec || canon_bin.empty()) canon_bin = binary;
            auto const cfg_str = config_path.string();

            uid_t const my_uid = ::getuid();
            gid_t const my_gid = ::getgid();
            auto args = build_linux_session_elevated_argv(
                canon_bin, config_path, has_dir ? workdir : std::filesystem::path{},
                static_cast<std::uint32_t>(my_uid), static_cast<std::uint32_t>(my_gid),
                pkexec->string(), setpriv->string());
            if (args.empty()) {
                out.error = "Failed to build session elevation arguments";
                return out;
            }
            std::vector<char*> argv;
            argv.reserve(args.size() + 1);
            for (auto& a : args) argv.push_back(a.data());
            argv.push_back(nullptr);

            int log_fd = ::open(log_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
            int devnull = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
            pid_t child = ::fork();
            if (child < 0) {
                if (log_fd >= 0) ::close(log_fd);
                if (devnull >= 0) ::close(devnull);
                out.error = std::string("fork failed: ") + std::strerror(errno);
                return out;
            }
            if (child == 0) {
                if (devnull >= 0) {
                    if (devnull == STDIN_FILENO) (void)::fcntl(devnull, F_SETFD, 0);
                    else (void)::dup2(devnull, STDIN_FILENO);
                }
                if (log_fd >= 0) {
                    if (log_fd == STDOUT_FILENO || log_fd == STDERR_FILENO) (void)::fcntl(log_fd, F_SETFD, 0);
                    (void)::dup2(log_fd, STDOUT_FILENO);
                    (void)::dup2(log_fd, STDERR_FILENO);
                }
                ::execv(args[0].c_str(), argv.data());
                ::_exit(127);
            }
            if (log_fd >= 0) ::close(log_fd);
            if (devnull >= 0) ::close(devnull);

            pid_t nexus_pid = -1;
            int status = 0;
            for (int i = 0; i < 1200; ++i) {
                pid_t res = ::waitpid(child, &status, WNOHANG);
                if (res == child) {
                    if (WIFEXITED(status) && (WEXITSTATUS(status) == 126 || WEXITSTATUS(status) == 127)) {
                        out.cancelled = true;
                        out.error = "Polkit session elevation cancelled";
                    } else {
                        out.error = sup_posix::format_posix_exit_error(log_path, status);
                    }
                    return out;
                }
                if (res < 0 && errno != EINTR) {
                    out.error = std::string("waitpid failed: ") + std::strerror(errno);
                    return out;
                }
                nexus_pid = find_elevated_core_descendant(child, my_uid, canon_bin, cfg_str);
                if (nexus_pid > 0) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            if (nexus_pid <= 0) {
                if (pid_t late = find_elevated_core_descendant(child, my_uid, canon_bin, cfg_str); late > 0) {
                    (void)::kill(late, SIGTERM);
                }
                (void)::kill(child, SIGTERM);
                (void)reap_child_bounded(child, status, 10, 25);
                out.error = "Timed out waiting for session elevation";
                return out;
            }
            for (int i = 0; i < 5; ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                pid_t res = ::waitpid(child, &status, WNOHANG);
                if (res == child) {
                    out.error = sup_posix::format_posix_exit_error(log_path, status);
                    return out;
                }
            }
            if (::kill(nexus_pid, 0) != 0) {
                bool reaped = reap_child_bounded(child, status, 20, 25);
                out.error = reaped ? sup_posix::format_posix_exit_error(log_path, status) : sup_posix::read_error_excerpt(log_path);
                if (out.error.empty()) out.error = "Elevated core exited immediately after launch";
                return out;
            }

            out.ok = true;
            out.handle.pid = static_cast<std::int64_t>(child);
            out.handle.signal_pid = static_cast<std::int64_t>(nexus_pid);
            out.handle.elevated_uid = static_cast<std::uint32_t>(my_uid);
            out.handle.elevated_canon_bin = std::move(canon_bin);
            out.handle.elevated_config_path = cfg_str;
            out.handle.elevated_session = true;
            return out;
        }
    }

    auto query_self_pid() noexcept -> std::uint64_t { return static_cast<std::uint64_t>(::getpid()); }

    auto query_self_memory_bytes() noexcept -> std::uint64_t {
        return read_proc_memory_bytes("/proc/self/smaps_rollup", "/proc/self/statm");
    }

    auto has_live_child(ChildHandle const& h) noexcept -> bool { return h.pid > 0; }

    auto poll_child_running(ChildHandle& h, std::filesystem::path const& startup_log, std::string& out_error) noexcept -> bool {
        return sup_posix::poll_waitpid_child(h, startup_log, out_error);
    }

    auto child_process_id(ChildHandle const& h) noexcept -> std::uint64_t {
        std::int64_t p = h.signal_pid > 0 ? h.signal_pid : h.pid;
        return p > 0 ? static_cast<std::uint64_t>(p) : 0;
    }

    auto child_memory_bytes(ChildHandle const& h) noexcept -> std::uint64_t {
        std::uint64_t const pid = child_process_id(h);
        if (pid == 0) return 0;
        char smaps[64]{}, statm[64]{};
        *std::format_to_n(smaps, sizeof(smaps) - 1, "/proc/{}/smaps_rollup", pid).out = '\0';
        *std::format_to_n(statm, sizeof(statm) - 1, "/proc/{}/statm", pid).out = '\0';
        return read_proc_memory_bytes(smaps, statm);
    }

    auto launch_child(
        std::filesystem::path const& binary,
        std::filesystem::path const& config_path,
        std::filesystem::path const& workdir,
        bool has_dir,
        std::filesystem::path const& log_path,
        bool elevate_session) -> ChildLaunchResult {
        if (elevate_session) return start_elevated_linux(binary, config_path, workdir, has_dir, log_path);
        return sup_posix::spawn_unprivileged_posix(binary, config_path, workdir, has_dir, log_path, [] {
            (void)::prctl(PR_SET_PDEATHSIG, SIGTERM);
        });
    }

    auto stop_child(ChildHandle const& h) -> std::string {
        sup_posix::stop_posix_process(h, [](pid_t sig_pid, ChildHandle const& ch) {
            return proc_matches_core(sig_pid, static_cast<uid_t>(ch.elevated_uid), ch.elevated_canon_bin, ch.elevated_config_path);
        });
        return {};
    }

    auto run_core_capture(
        std::vector<std::string> const& args,
        std::string_view ok_fallback,
        std::string_view fail_fallback) -> ValidationResult {
        return sup_posix::run_capture_posix(args, ok_fallback, fail_fallback);
    }
}
