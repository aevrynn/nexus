module;
#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>

module relay;
import platform.unique_fd;
import :platform;

namespace relay::unix_listener_detail {
    namespace {
        auto configure_unix_fd(int fd) noexcept -> bool {
            if (fd < 0) return false;
#if defined(SO_NOSIGPIPE)
            int one = 1;
            (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
            int fl = ::fcntl(fd, F_GETFL, 0);
            if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0 || ::fcntl(fd, F_SETFD, FD_CLOEXEC) < 0)
                return false;
            return true;
        }
    }

    auto open_unix_socket() noexcept -> platform::UniqueFd {
        platform::UniqueFd fd(::socket(AF_UNIX, SOCK_STREAM, 0));
        if (fd && !configure_unix_fd(fd.get())) {
            int err = errno;
            fd.reset();
            errno = err;
        }
        return fd;
    }

    auto accept_unix_socket(int listener_fd) noexcept -> platform::UniqueFd {
        platform::UniqueFd fd(::accept(listener_fd, nullptr, nullptr));
        if (fd && !configure_unix_fd(fd.get())) {
            int err = errno;
            fd.reset();
            errno = err;
        }
        return fd;
    }
}
