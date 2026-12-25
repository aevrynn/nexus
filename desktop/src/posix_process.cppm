module;

#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <sys/wait.h>
#include <unistd.h>

export module desktop.posix_process;

import std;
import desktop.os;

namespace desktop::posix {
    // Returns an owned pollable descriptor, or -1 to use waitid.
    auto open_exit_event(pid_t pid) noexcept -> int;
}

export namespace desktop::posix {
    using Clock = std::chrono::steady_clock;

    [[nodiscard]] inline auto poll_timeout(Clock::time_point deadline) noexcept -> int {
        if (deadline == Clock::time_point::max()) return -1;
        auto ms = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
        return static_cast<int>(std::clamp<std::int64_t>(ms, 0, std::numeric_limits<int>::max()));
    }

    // One process event source per operation, including repeated checks during elevation.
    class ChildExitWaiter {
        pid_t pid_;
        int fd_ = -1;
        std::future<int> fallback_;

        auto close_event() noexcept -> void {
            if (fd_ >= 0) ::close(std::exchange(fd_, -1));
        }

        // Older kernels and restricted environments can deny pidfd_open. WNOWAIT
        // leaves the exit status for the owning thread even after a startup timeout.
        auto wait_without_fd(Clock::time_point deadline) -> int {
            if (!fallback_.valid()) {
                std::promise<int> ready;
                fallback_ = ready.get_future();
                std::thread([pid = pid_, ready = std::move(ready)]() mutable {
                    siginfo_t info{};
                    int result;
                    do {
                        result = ::waitid(P_PID, static_cast<id_t>(pid), &info, WEXITED | WNOWAIT);
                    } while (result < 0 && errno == EINTR);
                    ready.set_value(result < 0 ? errno : 0);
                }).detach();
            }
            return fallback_.wait_until(deadline) == std::future_status::ready ? fallback_.get() : 0;
        }

    public:
        explicit ChildExitWaiter(pid_t pid) noexcept : pid_(pid), fd_(pid > 0 ? open_exit_event(pid) : -1) {}

        ChildExitWaiter(ChildExitWaiter const&) = delete;
        auto operator=(ChildExitWaiter const&) -> ChildExitWaiter& = delete;
        ~ChildExitWaiter() { close_event(); }

        // An elevated macOS process may belong to launchd. Observe it without reaping.
        [[nodiscard]] auto exit_event_until(Clock::time_point deadline) noexcept -> std::optional<bool> {
            while (fd_ >= 0) {
                auto const ms = poll_timeout(deadline);
                if (ms == 0) return false;
                pollfd event{fd_, POLLIN, 0};
                int n = ::poll(&event, 1, ms);
                if (n < 0 && errno == EINTR) continue;
                if (n == 0) continue;
                if (n > 0 && (event.revents & (POLLIN | POLLHUP))) return true;
                close_event();
            }
            return std::nullopt;
        }

        // Same return convention as waitpid(WNOHANG). Always check status at the
        // deadline, including a child that exited before event registration.
        [[nodiscard]] auto wait_until(int& status, Clock::time_point deadline) -> pid_t {
            if (pid_ <= 0) { errno = EINVAL; return -1; }
            for (;;) {
                auto result = ::waitpid(pid_, &status, WNOHANG);
                if (result < 0 && errno == EINTR) continue;
                if (result != 0 || Clock::now() >= deadline) return result;
                if (exit_event_until(deadline).has_value()) continue;
                // A denied waitid must not turn a ready future into a spin loop.
                if (auto error = wait_without_fd(deadline)) {
                    errno = error;
                    return -1;
                }
            }
        }

        [[nodiscard]] auto wait_for(int& status, std::chrono::milliseconds timeout) -> pid_t {
            return wait_until(status, Clock::now() + timeout);
        }
    };

    enum class Executable { exact_path, search_path };

    // Keep one deadline for pipe I/O and process exit. EOF may precede exit
    // and an unbounded stream may continue long after the output cap is reached.
    [[nodiscard]] auto capture(std::vector<std::string> const& args, std::size_t max_bytes,
        std::optional<std::chrono::milliseconds> timeout, std::string_view timeout_msg, bool merge_stderr,
        Executable executable = Executable::exact_path)
        -> os::CapturedProcResult {
        if (args.empty() || args[0].empty()) return {false, -1, "empty command"};
        int pipefd[2]{-1, -1};
        if (::pipe(pipefd) != 0) return {false, -1, "pipe() failed"};
        (void)::fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
        (void)::fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);

        std::vector<char*> argv;
        argv.reserve(args.size() + 1);
        for (auto const& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);

        int devnull = ::open("/dev/null", O_RDWR | O_CLOEXEC);
        if (devnull < 0) {
            ::close(pipefd[0]);
            ::close(pipefd[1]);
            return {false, -1, "cannot open /dev/null"};
        }
        pid_t child = ::fork();
        if (child < 0) {
            ::close(devnull);
            ::close(pipefd[0]);
            ::close(pipefd[1]);
            return {false, -1, "fork() failed"};
        }
        if (child == 0) {
            ::close(pipefd[0]);
            auto redirect = [](int src, int dst) {
                if (src == dst) return ::fcntl(src, F_SETFD, 0) == 0;
                return ::dup2(src, dst) >= 0;
            };
            // Preserve pipefd[1] even when the parent had closed standard fds.
            if (!redirect(devnull, STDIN_FILENO) || !redirect(pipefd[1], STDOUT_FILENO) ||
                !redirect(merge_stderr ? STDOUT_FILENO : devnull, STDERR_FILENO)) ::_exit(127);
            if (executable == Executable::search_path) ::execvp(argv[0], argv.data());
            else ::execv(argv[0], argv.data());
            ::_exit(127);
        }
        ::close(devnull);
        ::close(pipefd[1]);

        auto const deadline = timeout ? Clock::now() + *timeout : Clock::time_point::max();
        std::string output;
        char buf[4096];
        bool eof = false;
        bool failed = false;
        for (;;) {
            auto const ms = poll_timeout(deadline);
            if (ms == 0) break;
            pollfd event{pipefd[0], POLLIN, 0};
            int pr = ::poll(&event, 1, ms);
            if (pr == 0 || (pr < 0 && errno == EINTR)) continue;
            if (pr < 0) { failed = true; break; }
            auto n = ::read(pipefd[0], buf, sizeof(buf));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { eof = n == 0; failed = n < 0; break; }
            output.append(buf, std::min(static_cast<std::size_t>(n), max_bytes - output.size()));
        }
        ::close(pipefd[0]);
        int status = 0;
        if (eof) {
            pid_t result;
            if (timeout) {
                result = ChildExitWaiter(child).wait_until(status, deadline);
            } else {
                do { result = ::waitpid(child, &status, 0); } while (result < 0 && errno == EINTR);
            }
            if (result == child) {
                int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
                if (!timeout && WIFSIGNALED(status)) code = 128 + WTERMSIG(status);
                return {true, code, std::move(output)};
            }
            if (result < 0 && errno == ECHILD) return {false, -1, "child status unavailable"};
            failed = result < 0;
        }
        (void)::kill(child, SIGKILL);
        while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        return {false, -1, failed ? "process capture failed" : std::string(timeout_msg)};
    }

    auto capture_interactive(std::vector<std::string> const& args) -> os::CapturedProcResult {
        // An interactive authorization prompt controls its own deadline.
        auto res = capture(args, 4096, std::nullopt, {}, true);
        while (!res.output.empty() &&
               (res.output.back() == ' ' || res.output.back() == '\t' || res.output.back() == '\r' || res.output.back() == '\n')) {
            res.output.pop_back();
        }
        return res;
    }
}
