module;

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

module desktop.single_instance;

import std;
import desktop.os;

namespace desktop {
    auto SingleInstanceGuard::reset() noexcept -> void {
        if (stop_) stop_->store(true, std::memory_order_release);
        if (wake_pipe_write_ >= 0) {
            char byte = 1;
            (void)::write(wake_pipe_write_, &byte, 1);
        }
        if (listener_.joinable()) listener_.join();
        if (listen_fd_ >= 0) { ::close(listen_fd_); listen_fd_ = -1; }
        if (wake_pipe_read_ >= 0) { ::close(wake_pipe_read_); wake_pipe_read_ = -1; }
        if (wake_pipe_write_ >= 0) { ::close(wake_pipe_write_); wake_pipe_write_ = -1; }
        if (!sock_path_.empty()) { ::unlink(sock_path_.c_str()); sock_path_.clear(); }
        stop_.reset();
    }

    SingleInstanceGuard::~SingleInstanceGuard() { reset(); }

    SingleInstanceGuard::SingleInstanceGuard(SingleInstanceGuard&& other) noexcept
        : handle_(std::exchange(other.handle_, 0)),
          listen_fd_(std::exchange(other.listen_fd_, -1)),
          wake_pipe_read_(std::exchange(other.wake_pipe_read_, -1)),
          wake_pipe_write_(std::exchange(other.wake_pipe_write_, -1)),
          sock_path_(std::move(other.sock_path_)),
          stop_(std::move(other.stop_)),
          listener_(std::move(other.listener_)) {}

    auto SingleInstanceGuard::operator=(SingleInstanceGuard&& other) noexcept -> SingleInstanceGuard& {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, 0);
            listen_fd_ = std::exchange(other.listen_fd_, -1);
            wake_pipe_read_ = std::exchange(other.wake_pipe_read_, -1);
            wake_pipe_write_ = std::exchange(other.wake_pipe_write_, -1);
            sock_path_ = std::move(other.sock_path_);
            stop_ = std::move(other.stop_);
            listener_ = std::move(other.listener_);
        }
        return *this;
    }

    auto SingleInstanceGuard::acquire(std::string const& app_id, std::function<void()> on_wakeup)
        -> std::unique_ptr<SingleInstanceGuard> {
        if (app_id.empty() || app_id.size() > 64 ||
            !std::ranges::all_of(app_id, [](unsigned char c) {
                return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
            })) {
            return nullptr;
        }
        auto make_fallback_dir = []() -> std::optional<std::filesystem::path> {
            std::error_code ec;
            auto tmp = std::filesystem::temp_directory_path(ec);
            if (ec || tmp.empty()) tmp = "/tmp";
            auto d = tmp / std::format("nexus-run-{}", ::geteuid());
            if (!os::create_private_dir_exclusive(d)) return std::nullopt;
            if (!os::secure_verify_private_dir(d, "single-instance runtime dir")) return std::nullopt;
            return d;
        };
        char const* xdg = std::getenv("XDG_RUNTIME_DIR");
        std::filesystem::path dir;
        if (xdg && *xdg && os::secure_verify_private_dir(std::filesystem::path(xdg), "XDG_RUNTIME_DIR")) {
            dir = std::filesystem::path(xdg);
        } else {
            auto fb = make_fallback_dir();
            if (!fb) return nullptr;
            dir = std::move(*fb);
        }
        std::string path = (dir / (app_id + ".sock")).string();

        sockaddr_un addr{};
        if (path.size() >= sizeof(addr.sun_path)) return nullptr;
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, path.data(), path.size());
        auto addr_len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size() + 1);

#ifdef SOCK_CLOEXEC
        int probe = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
        int probe = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (probe >= 0) (void)::fcntl(probe, F_SETFD, FD_CLOEXEC);
#endif
        if (probe >= 0) {
#ifdef SO_NOSIGPIPE
            int one = 1;
            (void)::setsockopt(probe, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
            if (::connect(probe, reinterpret_cast<sockaddr const*>(&addr), addr_len) == 0) {
#ifdef MSG_NOSIGNAL
                (void)::send(probe, "WAKEUP\n", 7, MSG_NOSIGNAL);
#else
                (void)::send(probe, "WAKEUP\n", 7, 0);
#endif
                ::close(probe);
                return nullptr;
            }
            ::close(probe);
        }

        struct stat existing_st{};
        if (::lstat(path.c_str(), &existing_st) == 0) {
            if (!S_ISSOCK(existing_st.st_mode)) return nullptr;
            if (::unlink(path.c_str()) != 0) return nullptr;
        }
#ifdef SOCK_CLOEXEC
        int srv = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
        int srv = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (srv >= 0) (void)::fcntl(srv, F_SETFD, FD_CLOEXEC);
#endif
        if (srv < 0) return nullptr;
        int bind_rc = -1;
        {
            static std::mutex bind_umask_mu;
            std::scoped_lock lk(bind_umask_mu);
            mode_t const prev_umask = ::umask(0177);
            bind_rc = ::bind(srv, reinterpret_cast<sockaddr const*>(&addr), addr_len);
            (void)::umask(prev_umask);
        }
        if (bind_rc != 0) {
            ::close(srv);
            return nullptr;
        }
        if (::chmod(path.c_str(), 0600) != 0) {
            ::close(srv);
            ::unlink(path.c_str());
            return nullptr;
        }
        if (::listen(srv, 8) != 0) {
            ::close(srv);
            ::unlink(path.c_str());
            return nullptr;
        }

        int wake_pipe[2]{-1, -1};
        if (::pipe(wake_pipe) != 0) {
            ::close(srv);
            ::unlink(path.c_str());
            return nullptr;
        }
        (void)::fcntl(wake_pipe[0], F_SETFD, FD_CLOEXEC);
        (void)::fcntl(wake_pipe[1], F_SETFD, FD_CLOEXEC);

        std::unique_ptr<SingleInstanceGuard> guard(new SingleInstanceGuard());
        guard->listen_fd_ = srv;
        guard->wake_pipe_read_ = wake_pipe[0];
        guard->wake_pipe_write_ = wake_pipe[1];
        guard->sock_path_ = std::move(path);
        guard->stop_ = std::make_shared<std::atomic<bool>>(false);
        std::uint32_t const expected_uid = static_cast<std::uint32_t>(::geteuid());
        guard->listener_ = std::thread(
            [stop = guard->stop_, listen_fd = srv, wake_rd = wake_pipe[0], cb = std::move(on_wakeup), expected_uid] {
                while (!stop->load(std::memory_order_acquire)) {
                    pollfd fds[2]{
                        {listen_fd, POLLIN, 0},
                        {wake_rd, POLLIN, 0},
                    };
                    int pr = ::poll(fds, 2, -1);
                    if (pr < 0) {
                        if (errno == EINTR) continue;
                        break;
                    }
                    if (stop->load(std::memory_order_acquire) || (fds[1].revents & POLLIN)) break;
                    if (!(fds[0].revents & POLLIN)) continue;
                    auto acc = os::accept_unix_same_uid(listen_fd, expected_uid);
                    if (acc.fd < 0) {
                        if (acc.retry) continue;
                        break;
                    }
                    timeval tv{0, 250000};
                    ::setsockopt(acc.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                    char buf[16]{};
                    ssize_t n = 0;
                    do { n = ::recv(acc.fd, buf, sizeof(buf), 0); } while (n < 0 && errno == EINTR);
                    ::close(acc.fd);
                    if (n > 0 && cb) cb();
                }
            });
        return guard;
    }
}
