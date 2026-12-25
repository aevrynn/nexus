module;

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

module desktop.os;

import std;
import desktop.posix_process;

namespace desktop::os {
    namespace {
        auto to_fd(std::uintptr_t handle) noexcept -> int {
            return handle == TcpStream::kInvalidHandle ? -1 : static_cast<int>(handle);
        }

        auto from_fd(int fd) noexcept -> std::uintptr_t {
            return fd < 0 ? TcpStream::kInvalidHandle : static_cast<std::uintptr_t>(fd);
        }
    }

    TcpStream::~TcpStream() { close(); }

    auto TcpStream::operator=(TcpStream&& other) noexcept -> TcpStream& {
        if (this != &other) {
            close();
            handle_ = std::exchange(other.handle_, kInvalidHandle);
        }
        return *this;
    }

    auto TcpStream::interrupt() const noexcept -> void {
        if (valid()) (void)::shutdown(to_fd(handle_), SHUT_RDWR);
    }

    auto TcpStream::close() noexcept -> void {
        int fd = to_fd(handle_);
        if (fd >= 0) {
            ::close(fd);
            handle_ = kInvalidHandle;
        }
    }

    auto TcpStream::connect(
        std::string const& host,
        std::uint16_t port,
        std::chrono::milliseconds timeout,
        std::string_view resolve_err,
        std::string_view connect_err) -> std::expected<TcpStream, std::string> {
        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        auto port_str = std::to_string(port);
        if (::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
            return std::unexpected(std::string(resolve_err));
        }
        int fd = -1;
        for (addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
#ifdef SOCK_CLOEXEC
            int s = ::socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC, ai->ai_protocol);
#else
            int s = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
            if (s >= 0) (void)::fcntl(s, F_SETFD, FD_CLOEXEC);
#endif
            if (s < 0) continue;
#ifdef SO_NOSIGPIPE
            int one = 1;
            (void)::setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
            timeval tv{};
            tv.tv_sec = static_cast<time_t>(timeout.count() / 1000);
            tv.tv_usec = static_cast<suseconds_t>((timeout.count() % 1000) * 1000);
            ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            ::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            int rc = 0;
            do {
                rc = ::connect(s, ai->ai_addr, ai->ai_addrlen);
            } while (rc != 0 && errno == EINTR);
            if (rc == 0) {
                fd = s;
                break;
            }
            ::close(s);
        }
        ::freeaddrinfo(res);
        if (fd < 0) return std::unexpected(std::string(connect_err));
        return TcpStream{from_fd(fd)};
    }

    auto TcpStream::send_all(std::string_view data, std::stop_token stop) -> bool {
        int fd = to_fd(handle_);
        if (fd < 0) return false;
#ifdef MSG_NOSIGNAL
        constexpr int kFlags = MSG_NOSIGNAL;
#else
        constexpr int kFlags = 0;
#endif
        std::size_t off = 0;
        while (off < data.size()) {
            if (stop.stop_requested()) return false;
            auto n = ::send(fd, data.data() + off, data.size() - off, kFlags);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return false;
            off += static_cast<std::size_t>(n);
        }
        return true;
    }

    auto TcpStream::poll_readable(int timeout_ms) -> int {
        int fd = to_fd(handle_);
        if (fd < 0) return -1;
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLIN;
        int prc = ::poll(&pfd, 1, timeout_ms);
        return (prc < 0 && errno == EINTR) ? 0 : prc;
    }

    auto TcpStream::recv_some(std::span<char> buf) -> std::ptrdiff_t {
        int fd = to_fd(handle_);
        if (fd < 0) return -1;
        for (;;) {
            auto n = ::recv(fd, buf.data(), buf.size(), 0);
            if (n < 0 && errno == EINTR) continue;
            return static_cast<std::ptrdiff_t>(n);
        }
    }

    namespace detail {
        constexpr auto clipboard_timeout = std::chrono::seconds(2);

        auto run_posix_clipboard_write(char const* const argv[], std::string const& text) -> bool {
            int pipefd[2]{-1, -1};
            if (::pipe(pipefd) != 0) return false;
            if (::fcntl(pipefd[0], F_SETFD, FD_CLOEXEC) < 0 || ::fcntl(pipefd[1], F_SETFD, FD_CLOEXEC) < 0 ||
                ::fcntl(pipefd[1], F_SETFL, O_NONBLOCK) < 0) {
                ::close(pipefd[0]);
                ::close(pipefd[1]);
                return false;
            }
            pid_t child = ::fork();
            if (child == 0) {
                ::close(pipefd[1]);
                if (pipefd[0] == STDIN_FILENO) {
                    if (::fcntl(pipefd[0], F_SETFD, 0) < 0) ::_exit(127);
                } else if (::dup2(pipefd[0], STDIN_FILENO) < 0) ::_exit(127);
                int devnull = ::open("/dev/null", O_WRONLY);
                if (devnull < 0 || ::dup2(devnull, STDOUT_FILENO) < 0 || ::dup2(devnull, STDERR_FILENO) < 0)
                    ::_exit(127);
                if (devnull > STDERR_FILENO) ::close(devnull);
                ::execvp(argv[0], const_cast<char* const*>(argv));
                ::_exit(127);
            }
            ::close(pipefd[0]);
            if (child < 0) { ::close(pipefd[1]); return false; }
            auto const deadline = posix::Clock::now() + clipboard_timeout;
            std::size_t off = 0;
            while (off < text.size() && posix::Clock::now() < deadline) {
                auto n = ::write(pipefd[1], text.data() + off, text.size() - off);
                if (n > 0) { off += static_cast<std::size_t>(n); continue; }
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    pollfd event{pipefd[1], POLLOUT, 0};
                    int ready = ::poll(&event, 1, posix::poll_timeout(deadline));
                    if ((ready < 0 && errno == EINTR) || (ready > 0 && (event.revents & POLLOUT))) continue;
                }
                break;
            }
            ::close(pipefd[1]);
            int status = 0;
            if (off == text.size()) {
                auto result = posix::ChildExitWaiter(child).wait_until(status, deadline);
                if (result == child) return WIFEXITED(status) && WEXITSTATUS(status) == 0;
                if (result < 0 && errno == ECHILD) return false;
            }
            (void)::kill(child, SIGKILL);
            while (::waitpid(child, &status, 0) < 0 && errno == EINTR) {}
            return false;
        }

        auto run_posix_clipboard_read(char const* const argv[]) -> std::string {
            std::vector<std::string> args;
            for (; *argv; ++argv) args.emplace_back(*argv);
            // An incomplete link or configuration must never be imported.
            constexpr std::size_t limit = 2u * 1024u * 1024u;
            auto result = posix::capture(args, limit + 1, clipboard_timeout, {}, false,
                posix::Executable::search_path);
            if (!result.launched || result.exit_code != 0 || result.output.size() > limit) return {};
            return std::move(result.output);
        }

        auto spawn_detached_posix_open(char const* tool, std::filesystem::path const& dir, bool redirect_stdio)
            -> std::expected<void, std::string> {
            pid_t pid = ::fork();
            if (pid < 0) return std::unexpected("fork failed");
            if (pid == 0) {
                pid_t grand = ::fork();
                if (grand == 0) {
                    if (redirect_stdio) {
                        int devnull = ::open("/dev/null", O_RDWR);
                        if (devnull >= 0) {
                            (void)::dup2(devnull, STDIN_FILENO);
                            (void)::dup2(devnull, STDOUT_FILENO);
                            (void)::dup2(devnull, STDERR_FILENO);
                            if (devnull > 2) ::close(devnull);
                        }
                    }
                    auto s = dir.string();
                    char* argv[] = {const_cast<char*>(tool), const_cast<char*>(s.c_str()), nullptr};
                    ::execvp(tool, argv);
                    ::_exit(127);
                }
                ::_exit(0);
            }
            int st = 0;
            while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
            return {};
        }

        auto copy_text_to_x11_wayland_clipboard(std::string const& text) -> bool {
            if (text.empty()) return false;
            if (char const* wl = std::getenv("WAYLAND_DISPLAY"); wl && *wl) {
                char const* const wl_argv[] = {"wl-copy", nullptr};
                if (run_posix_clipboard_write(wl_argv, text)) return true;
            }
            if (char const* x11 = std::getenv("DISPLAY"); x11 && *x11) {
                char const* const xclip_argv[] = {"xclip", "-selection", "clipboard", nullptr};
                if (run_posix_clipboard_write(xclip_argv, text)) return true;
                char const* const xsel_argv[] = {"xsel", "--clipboard", "--input", nullptr};
                if (run_posix_clipboard_write(xsel_argv, text)) return true;
            }
            return false;
        }

        auto read_text_from_x11_wayland_clipboard() -> std::string {
            if (char const* wl = std::getenv("WAYLAND_DISPLAY"); wl && *wl) {
                char const* const wl_argv[] = {"wl-paste", "--no-newline", nullptr};
                if (auto s = run_posix_clipboard_read(wl_argv); !s.empty()) return s;
            }
            if (char const* x11 = std::getenv("DISPLAY"); x11 && *x11) {
                char const* const xclip_argv[] = {"xclip", "-selection", "clipboard", "-o", nullptr};
                if (auto s = run_posix_clipboard_read(xclip_argv); !s.empty()) return s;
                char const* const xsel_argv[] = {"xsel", "--clipboard", "--output", nullptr};
                if (auto s = run_posix_clipboard_read(xsel_argv); !s.empty()) return s;
            }
            return {};
        }
    }
}
