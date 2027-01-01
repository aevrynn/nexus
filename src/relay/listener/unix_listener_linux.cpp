module;
#include <sys/socket.h>

module relay;
import platform.unique_fd;
import :platform;

namespace relay::unix_listener_detail {
    auto open_unix_socket() noexcept -> platform::UniqueFd {
        return platform::UniqueFd(::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    }

    auto accept_unix_socket(int listener_fd) noexcept -> platform::UniqueFd {
        return platform::UniqueFd(::accept4(listener_fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC));
    }
}
