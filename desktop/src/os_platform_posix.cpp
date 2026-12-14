module;

#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

module desktop.os;

import std;

namespace desktop::os {
    auto ignore_sigpipe() noexcept -> void { std::signal(SIGPIPE, SIG_IGN); }
    auto current_pid() noexcept -> std::uint64_t { return static_cast<std::uint64_t>(::getpid()); }
    auto current_uid() noexcept -> std::uint32_t { return static_cast<std::uint32_t>(::geteuid()); }
    auto path_env_separator() noexcept -> char { return ':'; }

    auto system_exec_fallback_dirs() noexcept -> std::span<std::string_view const> {
        static constexpr std::array<std::string_view, 4> kDirs{"/usr/bin", "/usr/sbin", "/sbin", "/bin"};
        return kDirs;
    }

    auto default_temp_fallback_dir() -> std::filesystem::path { return "/tmp"; }

    auto detect_system_locale_raw() -> std::string {
        for (char const* var : {"LC_ALL", "LC_MESSAGES", "LANG"}) {
            if (char const* v = std::getenv(var); v && *v && std::string_view(v) != "C" && std::string_view(v) != "POSIX") {
                return std::string(v);
            }
        }
        return {};
    }

    auto is_executable_file(std::filesystem::path const& path) -> bool {
        if (path.empty()) return false;
        std::error_code ec;
        if (!std::filesystem::is_regular_file(path, ec) || ec) return false;
        return ::access(path.c_str(), X_OK) == 0;
    }

    auto resolve_trusted_root_executable(std::filesystem::path const& path)
        -> std::optional<std::filesystem::path> {
        if (path.empty() || !path.is_absolute()) return std::nullopt;
        auto is_root_owned_safe_dir = [](std::filesystem::path const& d) noexcept -> bool {
            if (d.empty()) return false;
            struct stat st{};
            return ::stat(d.c_str(), &st) == 0 && S_ISDIR(st.st_mode) &&
                   st.st_uid == 0 && (st.st_mode & 0022) == 0;
        };
        if (!is_root_owned_safe_dir(path.parent_path())) return std::nullopt;
        std::error_code ec;
        auto canon = std::filesystem::canonical(path, ec);
        if (ec || canon.empty() || !canon.is_absolute()) return std::nullopt;
        for (auto dir = canon.parent_path(); !dir.empty();) {
            if (!is_root_owned_safe_dir(dir)) return std::nullopt;
            auto next = dir.parent_path();
            if (next == dir) break;
            dir = std::move(next);
        }
        struct stat st{};
        if (::lstat(canon.c_str(), &st) != 0) return std::nullopt;
        if (!S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0022) != 0 || (st.st_mode & 0111) == 0) {
            return std::nullopt;
        }
        if (::access(canon.c_str(), X_OK) != 0) return std::nullopt;
        return canon;
    }

    auto validate_executable_file_perms(std::filesystem::path const& path) -> std::expected<void, std::string> {
        if (::access(path.c_str(), X_OK) != 0) return std::unexpected("core binary is not executable");
        struct stat st{};
        if (::stat(path.c_str(), &st) != 0) return std::unexpected("cannot stat core binary");
        if ((st.st_mode & 0002) != 0) return std::unexpected("core binary must not be world-writable");
        return {};
    }

    auto chmod_private_dir(std::filesystem::path const& dir) noexcept -> void {
        if (!dir.empty()) (void)::chmod(dir.c_str(), 0700);
    }

    auto chmod_private_dir_if_needed(std::filesystem::path const& dir, bool created) noexcept -> void {
        if (dir.empty()) return;
        struct stat st{};
        if (created || (::stat(dir.c_str(), &st) == 0 && (st.st_mode & 0077) != 0)) {
            (void)::chmod(dir.c_str(), 0700);
        }
    }

    auto secure_verify_private_dir(std::filesystem::path const& dir, std::string_view label)
        -> std::expected<void, std::string> {
        int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            return std::unexpected(std::string(label) + " must be a real directory (not a symlink)");
        }
        struct stat st{};
        bool const ok_stat = (::fstat(fd, &st) == 0 && S_ISDIR(st.st_mode));
        if (!ok_stat) {
            ::close(fd);
            return std::unexpected(std::string(label) + " must be a real directory (not a symlink)");
        }
        if (st.st_uid != ::geteuid()) {
            ::close(fd);
            return std::unexpected(std::string(label) + " is not owned by current user");
        }
        if ((st.st_mode & 0077) != 0 && ::fchmod(fd, 0700) != 0) {
            ::close(fd);
            return std::unexpected("failed to set 0700 on " + std::string(label));
        }
        ::close(fd);
        return {};
    }

    auto ensure_private_db_perms(std::filesystem::path const& db_path) noexcept -> void {
        (void)::chmod(db_path.c_str(), 0600);
        auto wal = db_path;
        wal += "-wal";
        (void)::chmod(wal.c_str(), 0600);
        auto shm = db_path;
        shm += "-shm";
        (void)::chmod(shm.c_str(), 0600);
    }

    auto precreate_private_file(std::filesystem::path const& path) noexcept -> void {
        int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            (void)::fchmod(fd, 0600);
            ::close(fd);
        } else if (errno == EEXIST) {
            (void)::chmod(path.c_str(), 0600);
        }
    }

    auto write_file_atomic_0600(std::filesystem::path const& path, std::string_view content) -> bool {
        std::error_code ec;
        if (!path.parent_path().empty()) std::filesystem::create_directories(path.parent_path(), ec);
        static std::atomic<std::uint64_t> seq{0};
        auto tmp = path.parent_path() /
            std::format(".{}.tmp.{}.{}", path.filename().string(), ::getpid(),
                        seq.fetch_add(1, std::memory_order_relaxed));
        int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return false;
        if (::fchmod(fd, 0600) != 0) {
            ::close(fd);
            ::unlink(tmp.c_str());
            return false;
        }
        std::size_t off = 0;
        while (off < content.size()) {
            auto n = ::write(fd, content.data() + off, content.size() - off);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                ::close(fd);
                ::unlink(tmp.c_str());
                return false;
            }
            off += static_cast<std::size_t>(n);
        }
        if (::close(fd) != 0 || std::rename(tmp.c_str(), path.c_str()) != 0) {
            ::unlink(tmp.c_str());
            return false;
        }
        return true;
    }

    auto write_file_exclusive_0600(
        std::filesystem::path const& path,
        std::string_view content,
        bool) -> bool {
        int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return false;
        if (::fchmod(fd, 0600) != 0) {
            ::close(fd);
            ::unlink(path.c_str());
            return false;
        }
        std::size_t off = 0;
        while (off < content.size()) {
            auto n = ::write(fd, content.data() + off, content.size() - off);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                ::close(fd);
                ::unlink(path.c_str());
                return false;
            }
            off += static_cast<std::size_t>(n);
        }
        if (::close(fd) != 0) {
            ::unlink(path.c_str());
            return false;
        }
        return true;
    }

    auto create_private_dir_exclusive(std::filesystem::path const& dir) -> std::expected<bool, std::string> {
        if (::mkdir(dir.c_str(), 0700) == 0) {
            (void)::chmod(dir.c_str(), 0700);
            return true;
        }
        if (errno == EEXIST) return false;
        return std::unexpected("mkdir failed");
    }

    auto overwrite_file_zeros(std::filesystem::path const& path, std::size_t len) noexcept -> void {
        if (path.empty() || len == 0) return;
        int fd = ::open(path.c_str(), O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return;
        std::array<char, 512> zeros{};
        std::size_t rem = len;
        while (rem > 0) {
            auto w = ::write(fd, zeros.data(), std::min(rem, zeros.size()));
            if (w <= 0) break;
            rem -= static_cast<std::size_t>(w);
        }
        ::close(fd);
    }

    auto fill_random_bytes(std::span<unsigned char> out) noexcept -> bool {
        int rfd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (rfd < 0) return false;
        std::size_t off = 0;
        while (off < out.size()) {
            auto n = ::read(rfd, out.data() + off, out.size() - off);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            off += static_cast<std::size_t>(n);
        }
        ::close(rfd);
        return off == out.size();
    }

    auto run_capture_stdout_bounded(
        std::vector<std::string> const& args,
        std::size_t max_bytes,
        std::chrono::milliseconds timeout,
        std::string_view timeout_msg) -> CapturedProcResult {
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
        pid_t child = ::fork();
        if (child < 0) {
            if (devnull >= 0) ::close(devnull);
            ::close(pipefd[0]);
            ::close(pipefd[1]);
            return {false, -1, "fork() failed"};
        }
        if (child == 0) {
            ::close(pipefd[0]);
            if (devnull >= 0) {
                if (devnull == STDIN_FILENO) (void)::fcntl(devnull, F_SETFD, 0);
                else (void)::dup2(devnull, STDIN_FILENO);
                if (devnull == STDERR_FILENO) (void)::fcntl(devnull, F_SETFD, 0);
                else (void)::dup2(devnull, STDERR_FILENO);
            }
            if (pipefd[1] == STDOUT_FILENO) (void)::fcntl(pipefd[1], F_SETFD, 0);
            else (void)::dup2(pipefd[1], STDOUT_FILENO);
            ::execv(args[0].c_str(), argv.data());
            ::_exit(127);
        }
        if (devnull >= 0) ::close(devnull);
        ::close(pipefd[1]);

        int flags = ::fcntl(pipefd[0], F_GETFL, 0);
        if (flags >= 0) (void)::fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);

        auto const deadline = std::chrono::steady_clock::now() + timeout;
        std::string out;
        char buf[4096];
        bool timed_out = false;
        bool eof = false;
        while (!eof) {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) { timed_out = true; break; }
            int rem_ms = static_cast<int>(std::min<std::int64_t>(
                200, std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()));
            pollfd pfd{pipefd[0], POLLIN, 0};
            int pr = ::poll(&pfd, 1, std::max(1, rem_ms));
            if (pr < 0 && errno == EINTR) continue;
            if (pr < 0) break;
            if (pr == 0) continue;
            for (;;) {
                auto n = ::read(pipefd[0], buf, sizeof(buf));
                if (n > 0) {
                    if (out.size() < max_bytes) {
                        out.append(buf, std::min<std::size_t>(static_cast<std::size_t>(n), max_bytes - out.size()));
                    }
                    continue;
                }
                if (n == 0) { eof = true; break; }
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                eof = true;
                break;
            }
            if (!eof && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL))) eof = true;
        }
        ::close(pipefd[0]);

        int st = 0;
        bool reaped = false;
        if (!timed_out) {
            for (;;) {
                pid_t w = ::waitpid(child, &st, WNOHANG);
                if (w == child || (w < 0 && errno != EINTR)) { reaped = true; break; }
                if (std::chrono::steady_clock::now() >= deadline) { timed_out = true; break; }
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
        }
        if (timed_out) {
            (void)::kill(child, SIGKILL);
            while (::waitpid(child, &st, 0) < 0 && errno == EINTR) {}
            return {false, -1, std::string(timeout_msg)};
        }
        if (!reaped) {
            while (::waitpid(child, &st, 0) < 0 && errno == EINTR) {}
        }
        return {true, WIFEXITED(st) ? WEXITSTATUS(st) : -1, std::move(out)};
    }

    auto run_execv_capture_combined(std::vector<std::string> const& args) -> CapturedProcResult {
        CapturedProcResult res{};
        if (args.empty() || args[0].empty()) return res;
        int pipefd[2]{-1, -1};
        if (::pipe(pipefd) != 0) return res;
        (void)::fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
        (void)::fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);
        std::vector<char*> argv;
        argv.reserve(args.size() + 1);
        for (auto const& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        int devnull = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        pid_t child = ::fork();
        if (child < 0) {
            if (devnull >= 0) ::close(devnull);
            ::close(pipefd[0]);
            ::close(pipefd[1]);
            return res;
        }
        if (child == 0) {
            ::close(pipefd[0]);
            if (devnull >= 0) {
                if (devnull == STDIN_FILENO) (void)::fcntl(devnull, F_SETFD, 0);
                else (void)::dup2(devnull, STDIN_FILENO);
            }
            if (pipefd[1] == STDOUT_FILENO || pipefd[1] == STDERR_FILENO) (void)::fcntl(pipefd[1], F_SETFD, 0);
            (void)::dup2(pipefd[1], STDOUT_FILENO);
            (void)::dup2(pipefd[1], STDERR_FILENO);
            ::execv(args[0].c_str(), argv.data());
            ::_exit(127);
        }
        if (devnull >= 0) ::close(devnull);
        ::close(pipefd[1]);
        res.launched = true;
        char buf[512];
        for (;;) {
            auto n = ::read(pipefd[0], buf, sizeof(buf));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            if (res.output.size() < 4096) res.output.append(buf, static_cast<std::size_t>(n));
        }
        ::close(pipefd[0]);
        int status = 0;
        while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        if (WIFEXITED(status)) res.exit_code = WEXITSTATUS(status);
        else if (WIFSIGNALED(status)) res.exit_code = 128 + WTERMSIG(status);
        while (!res.output.empty() &&
               (res.output.back() == ' ' || res.output.back() == '\t' || res.output.back() == '\r' || res.output.back() == '\n')) {
            res.output.pop_back();
        }
        return res;
    }
}
