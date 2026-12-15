module;
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

module platform.service_manager;
import std;

namespace platform::service_manager_detail {
    auto write_service_file_posix(std::filesystem::path const& path, std::string_view text)
        -> std::expected<void, std::string> {
        std::error_code ec;
        if (!path.parent_path().empty()) {
            std::filesystem::create_directories(path.parent_path(), ec);
            if (ec) return std::unexpected("failed creating directory: " + ec.message());
        }
        auto st = std::filesystem::symlink_status(path, ec);
        if (!ec) {
            if (st.type() == std::filesystem::file_type::symlink)
                return std::unexpected("refusing to overwrite symlink service file: " + path.string());
            if (st.type() != std::filesystem::file_type::regular)
                return std::unexpected("service destination is not a regular file: " + path.string());
        } else if (ec != std::errc::no_such_file_or_directory) {
            return std::unexpected(std::format("failed inspecting '{}': {}", path.string(), ec.message()));
        }
        static std::atomic<std::uint64_t> tmp_seq{0};
        auto tmp = path;
        tmp += std::format(".tmp.{}.{}", ::getpid(), tmp_seq.fetch_add(1, std::memory_order_relaxed));
        int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0644);
        if (fd < 0)
            return std::unexpected(std::format("failed creating temp service file '{}': {}", tmp.string(),
                std::error_code(errno, std::generic_category()).message()));
        std::size_t off = 0;
        while (off < text.size()) {
            auto n = ::write(fd, text.data() + off, text.size() - off);
            if (n < 0) {
                if (errno == EINTR) continue;
                int err = errno;
                ::close(fd);
                std::filesystem::remove(tmp, ec);
                return std::unexpected(std::format("failed writing '{}': {}", path.string(),
                    std::error_code(err, std::generic_category()).message()));
            }
            off += static_cast<std::size_t>(n);
        }
        if (::close(fd) != 0) {
            int err = errno;
            std::filesystem::remove(tmp, ec);
            return std::unexpected(std::format("failed closing '{}': {}", path.string(),
                std::error_code(err, std::generic_category()).message()));
        }
        std::filesystem::rename(tmp, path, ec);
        if (ec) {
            std::error_code rm_ec;
            std::filesystem::remove(tmp, rm_ec);
            return std::unexpected(std::format("failed installing '{}': {}", path.string(), ec.message()));
        }
        return {};
    }

    auto run_service_cmd_capture(char const* const argv[], bool capture_stdout, bool capture_stderr,
        std::string_view stdin_bytes, bool trim_eol) -> PosixCmdResult {
        int pipefd[2]{-1, -1}, inpipe[2]{-1, -1};
        bool const capture = capture_stdout || capture_stderr, has_stdin = !stdin_bytes.empty();
        auto close_pipes = [&]() noexcept {
            for (int* p : {pipefd, inpipe}) {
                if (p[0] >= 0) ::close(p[0]);
                if (p[1] >= 0) ::close(p[1]);
            }
        };
        auto hoist_fd = [](int& fd) noexcept -> bool {
            if (fd < 0) return true;
            if (fd > 2) return ::fcntl(fd, F_SETFD, FD_CLOEXEC) == 0;
            int n = ::fcntl(fd, F_DUPFD_CLOEXEC, 3);
            if (n < 0) return false;
            ::close(fd);
            fd = n;
            return true;
        };
        auto set_nb = [](int fd) noexcept -> bool {
            int fl = ::fcntl(fd, F_GETFL, 0);
            return fl >= 0 && ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0;
        };
        if (capture && (::pipe(pipefd) != 0 || !hoist_fd(pipefd[0]) || !hoist_fd(pipefd[1]) || !set_nb(pipefd[0]))) {
            close_pipes();
            return {};
        }
        if (has_stdin) {
            if (::pipe(inpipe) != 0 || !hoist_fd(inpipe[0]) || !hoist_fd(inpipe[1]) || !set_nb(inpipe[1])) {
                close_pipes();
                return {};
            }
#ifdef F_SETNOSIGPIPE
            if (::fcntl(inpipe[1], F_SETNOSIGPIPE, 1) != 0) {
                close_pipes();
                return {};
            }
#endif
        }
        pid_t pid = ::fork();
        if (pid < 0) {
            close_pipes();
            return {};
        }
        if (pid == 0) {
            if (int devnull = ::open("/dev/null", O_WRONLY); devnull >= 0) {
                if (!hoist_fd(devnull)) ::_exit(127);
                if (!capture_stderr && ::dup2(devnull, STDERR_FILENO) < 0) ::_exit(127);
                if (!capture_stdout && ::dup2(devnull, STDOUT_FILENO) < 0) ::_exit(127);
                ::close(devnull);
            }
            if (has_stdin) {
                ::close(inpipe[1]);
                if (::dup2(inpipe[0], STDIN_FILENO) < 0) ::_exit(127);
                ::close(inpipe[0]);
            }
            if (capture) {
                ::close(pipefd[0]);
                if (capture_stdout && ::dup2(pipefd[1], STDOUT_FILENO) < 0) ::_exit(127);
                if (capture_stderr && ::dup2(pipefd[1], STDERR_FILENO) < 0) ::_exit(127);
                ::close(pipefd[1]);
            }
            ::execvp(argv[0], const_cast<char* const*>(argv));
            ::_exit(127);
        }
        int in_fd = -1, out_fd = -1;
        if (has_stdin) { ::close(inpipe[0]); in_fd = inpipe[1]; }
        if (capture) { ::close(pipefd[1]); out_fd = pipefd[0]; }
        PosixCmdResult res{};
        std::size_t in_off = 0;
        while (in_fd >= 0 || out_fd >= 0) {
            struct pollfd fds[2]{};
            nfds_t nfds = 0;
            int in_i = -1, out_i = -1;
            if (in_fd >= 0) { in_i = static_cast<int>(nfds); fds[nfds++] = {in_fd, POLLOUT, 0}; }
            if (out_fd >= 0) { out_i = static_cast<int>(nfds); fds[nfds++] = {out_fd, POLLIN, 0}; }
            if (::poll(fds, nfds, -1) < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (in_i >= 0) {
                if (fds[in_i].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                    ::close(in_fd);
                    in_fd = -1;
                } else if (fds[in_i].revents & POLLOUT) {
                    auto write_nosigpipe = [](int fd, char const* data, std::size_t len) noexcept -> ssize_t {
#ifdef F_SETNOSIGPIPE
                        return ::write(fd, data, len);
#else
                        sigset_t pipe_set{}, prev_set{}, pending{};
                        sigemptyset(&pipe_set);
                        sigaddset(&pipe_set, SIGPIPE);
                        bool const masked = (::pthread_sigmask(SIG_BLOCK, &pipe_set, &prev_set) == 0);
                        bool const already_pending = masked && (::sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1);
                        auto n = ::write(fd, data, len);
                        int const saved = errno;
                        if (masked) {
                            if (n < 0 && saved == EPIPE && !already_pending) {
                                struct timespec zero{0, 0};
                                (void)::sigtimedwait(&pipe_set, nullptr, &zero);
                            }
                            (void)::pthread_sigmask(SIG_SETMASK, &prev_set, nullptr);
                        }
                        errno = saved;
                        return n;
#endif
                    };
                    auto n = write_nosigpipe(in_fd, stdin_bytes.data() + in_off, stdin_bytes.size() - in_off);
                    if (n > 0) {
                        in_off += static_cast<std::size_t>(n);
                        if (in_off >= stdin_bytes.size()) { ::close(in_fd); in_fd = -1; }
                    } else if (!(n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))) {
                        ::close(in_fd);
                        in_fd = -1;
                    }
                }
            }
            if (out_i >= 0 && (fds[out_i].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
                char buf[256];
                auto n = ::read(out_fd, buf, sizeof(buf));
                if (n > 0) {
                    if (res.output.size() < 4096)
                        res.output.append(buf, std::min<std::size_t>(static_cast<std::size_t>(n), 4096 - res.output.size()));
                } else if (!(n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))) {
                    ::close(out_fd);
                    out_fd = -1;
                }
            }
        }
        if (in_fd >= 0) ::close(in_fd);
        if (out_fd >= 0) ::close(out_fd);
        res.stdin_complete = (!has_stdin || in_off == stdin_bytes.size());
        if (trim_eol)
            while (!res.output.empty() && (res.output.back() == '\n' || res.output.back() == '\r')) res.output.pop_back();
        int status = 0;
        for (;;) {
            auto w = ::waitpid(pid, &status, 0);
            if (w < 0 && errno == EINTR) continue;
            if (w == pid && WIFEXITED(status)) {
                res.spawned = true;
                res.exit_code = WEXITSTATUS(status);
            }
            break;
        }
        return res;
    }

    auto run_service_cmd(char const* const argv[], std::string* out) -> bool {
        auto res = run_service_cmd_capture(argv, out != nullptr, false);
        if (out) *out = std::move(res.output);
        return res.spawned && res.exit_code == 0;
    }
}
