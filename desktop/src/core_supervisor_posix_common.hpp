// Shared POSIX child spawn/stop/capture helpers for core_supervisor_{linux,macos,other}.cpp.
#pragma once

namespace desktop::sup_posix {
    inline auto read_error_excerpt(std::filesystem::path const& path) -> std::string {
        std::ifstream in(path, std::ios::binary);
        if (!in) return {};
        std::string raw(512, '\0');
        in.read(raw.data(), static_cast<std::streamsize>(raw.size()));
        raw.resize(static_cast<std::size_t>(in.gcount()));

        std::string out;
        out.reserve(raw.size());
        bool prev_space = true;
        for (unsigned char ch : raw) {
            if (ch == '\r' || ch == '\n' || ch == '\t' || ch == ' ') {
                if (!prev_space) { out.push_back(' '); prev_space = true; }
            } else {
                out.push_back(static_cast<char>(ch));
                prev_space = false;
            }
        }
        while (!out.empty() && out.back() == ' ') out.pop_back();
        if (out.size() > 220) { out.resize(217); out += "..."; }
        return out;
    }

    inline auto format_posix_exit_error(std::filesystem::path const& log_path, int status) -> std::string {
        if (auto excerpt = read_error_excerpt(log_path); !excerpt.empty()) return excerpt;
        if (WIFEXITED(status)) return std::format("exit code {}", WEXITSTATUS(status));
        if (WIFSIGNALED(status)) return std::format("signal {}", WTERMSIG(status));
        return "process terminated";
    }

    inline auto poll_waitpid_child(
        sup_os::ChildHandle& h,
        std::filesystem::path const& startup_log,
        std::string& out_error) noexcept -> bool {
        if (h.pid <= 0) return false;
        int status = 0;
        pid_t const target = static_cast<pid_t>(h.pid);
        pid_t res = ::waitpid(target, &status, WNOHANG);
        if (res == target) {
            h.pid = -1;
            h.signal_pid = -1;
            h.elevated_session = false;
            try { out_error = format_posix_exit_error(startup_log, status); } catch (...) {}
            return false;
        }
        if (res < 0) {
            if (errno == EINTR) return true;
            h.pid = -1;
            h.signal_pid = -1;
            h.elevated_session = false;
            return false;
        }
        return res == 0;
    }

    inline auto run_capture_posix(
        std::vector<std::string> const& args,
        std::string_view ok_fallback,
        std::string_view fail_fallback) -> ValidationResult {
        if (args.empty()) return {false, std::string(fail_fallback)};
        auto result = posix::capture(args, 4096, std::chrono::seconds(5), "core check timed out", true);
        if (!result.launched) return {false, std::move(result.output)};
        auto& output = result.output;
        while (!output.empty() && (output.back() == '\n' || output.back() == '\r')) output.pop_back();
        bool ok = result.exit_code == 0;
        return {ok, output.empty() ? std::string(ok ? ok_fallback : fail_fallback) : std::move(output)};
    }

    template <typename PostForkFn>
    inline auto spawn_unprivileged_posix(
        std::filesystem::path const& binary,
        std::filesystem::path const& config_path,
        std::filesystem::path const& workdir,
        bool has_dir,
        std::filesystem::path const& log_path,
        PostForkFn&& post_fork_child) -> sup_os::ChildLaunchResult {
        sup_os::ChildLaunchResult out{};
        std::vector<std::string> args{binary.string()};
        if (has_dir) { args.push_back("-D"); args.push_back(workdir.string()); }
        args.push_back("run");
        args.push_back("--config");
        args.push_back(config_path.string());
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
            post_fork_child();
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

        int status = 0;
        auto res = posix::ChildExitWaiter(child).wait_for(status, std::chrono::milliseconds(200));
        if (res == child) { out.error = format_posix_exit_error(log_path, status); return out; }
        if (res < 0) { out.error = std::string("waitpid failed: ") + std::strerror(errno); return out; }
        out.ok = true;
        out.handle.pid = static_cast<std::int64_t>(child);
        out.handle.signal_pid = -1;
        return out;
    }

    template <typename VerifyGrandchildFn>
    inline auto stop_posix_process(sup_os::ChildHandle const& h, VerifyGrandchildFn&& verify_grandchild) -> void {
        pid_t const wait_pid = static_cast<pid_t>(h.pid);
        pid_t const sig_pid = static_cast<pid_t>(h.signal_pid > 0 ? h.signal_pid : h.pid);
        int status = 0;
        posix::ChildExitWaiter waiter(wait_pid);
        if (waiter.wait_until(status, posix::Clock::now()) != 0) return;

        bool const is_grandchild = (sig_pid > 0 && sig_pid != wait_pid);
        auto can_signal = [&]() -> bool {
            return !is_grandchild || verify_grandchild(sig_pid, h);
        };

        if (can_signal()) (void)::kill(sig_pid, SIGTERM);
        if (waiter.wait_for(status, std::chrono::milliseconds(1500)) != 0) return;

        if (can_signal()) (void)::kill(sig_pid, SIGKILL);
        if (is_grandchild) {
            (void)waiter.wait_for(status, std::chrono::seconds(2));
        } else {
            while (::waitpid(wait_pid, &status, 0) < 0 && errno == EINTR) {}
        }
    }
}
