module;

#include <cerrno>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

module desktop.single_instance;

import std;
import desktop.os;

namespace desktop {
    SingleInstanceGuard::~SingleInstanceGuard() {
        if (stop_write_ >= 0) {
            // Signal the listener even when another process is inheriting the pipe before exec.
            char const byte = 1;
            (void)::write(stop_write_, &byte, 1);
        }
        if (listener_.joinable()) listener_.join();
        if (stop_write_ >= 0) ::close(stop_write_);
        if (stop_read_ >= 0) ::close(stop_read_);
        if (!path_.empty()) ::unlink(path_.c_str());
        if (listener_fd_ >= 0) ::close(listener_fd_);
    }

    auto SingleInstanceGuard::acquire(std::string const& app_id, std::function<void()> on_wakeup)
        -> std::unique_ptr<SingleInstanceGuard> {
        if (!valid_app_id(app_id)) return nullptr;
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
        if (probe < 0) return nullptr;
        // A same-user connection is the entire wakeup signal. No payload or read timeout.
        int const connected = ::connect(probe, reinterpret_cast<sockaddr const*>(&addr), addr_len);
        int const connect_error = errno;
        ::close(probe);
        if (connected == 0 || (connect_error != ENOENT && connect_error != ECONNREFUSED)) return nullptr;

        if (connect_error == ECONNREFUSED) {
            struct stat existing{};
            if (::lstat(path.c_str(), &existing) == 0) {
                if (!S_ISSOCK(existing.st_mode) || ::unlink(path.c_str()) != 0) return nullptr;
            }
        }
        auto guard = std::unique_ptr<SingleInstanceGuard>(new SingleInstanceGuard());
#ifdef SOCK_CLOEXEC
        int srv = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
        int srv = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (srv >= 0) (void)::fcntl(srv, F_SETFD, FD_CLOEXEC);
#endif
        if (srv < 0) return nullptr;
        guard->listener_fd_ = srv;
        {
            static std::mutex bind_umask_mu;
            std::scoped_lock lk(bind_umask_mu);
            mode_t const prev_umask = ::umask(0177);
            int const rc = ::bind(srv, reinterpret_cast<sockaddr const*>(&addr), addr_len);
            (void)::umask(prev_umask);
            if (rc != 0) return nullptr;
        }
        guard->path_ = std::move(path);
        if (::chmod(guard->path_.c_str(), 0600) != 0 || ::listen(srv, 8) != 0) return nullptr;

        int wake_pipe[2]{-1, -1};
        if (::pipe(wake_pipe) != 0) return nullptr;
        guard->stop_read_ = wake_pipe[0];
        guard->stop_write_ = wake_pipe[1];
        if (::fcntl(guard->stop_read_, F_SETFD, FD_CLOEXEC) != 0 ||
            ::fcntl(guard->stop_write_, F_SETFD, FD_CLOEXEC) != 0) return nullptr;

        std::uint32_t const expected_uid = static_cast<std::uint32_t>(::geteuid());
        guard->listener_ = std::thread([srv, stop = guard->stop_read_, cb = std::move(on_wakeup), expected_uid] {
            pollfd fds[2]{{srv, POLLIN, 0}, {stop, POLLIN, 0}};
            for (;;) {
                if (::poll(fds, 2, -1) < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (fds[1].revents || !(fds[0].revents & POLLIN)) break;
                auto acc = os::accept_unix_same_uid(srv, expected_uid);
                if (acc.fd < 0) {
                    if (acc.retry) continue;
                    break;
                }
                ::close(acc.fd);
                if (cb) cb();
            }
        });
        return guard;
    }
}
