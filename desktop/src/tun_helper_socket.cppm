module;

#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

export module desktop.tun_helper_socket;

import std;
import desktop.posix_process;

namespace desktop::helper_socket {
    auto wait_ready(int fd, short events, posix::Clock::time_point deadline) noexcept -> bool {
        pollfd pfd{fd, events, 0};
        for (;;) {
            int ms = posix::poll_timeout(deadline);
            if (ms == 0) return false;
            int ready = ::poll(&pfd, 1, ms);
            if (ready < 0 && errno == EINTR) continue;
            return ready > 0 && (pfd.revents & (events | POLLHUP | POLLERR)) != 0;
        }
    }
}

export namespace desktop::helper_socket {
    using Deadline = std::chrono::steady_clock::time_point;

    [[nodiscard]] auto prepare(int fd) noexcept -> bool {
        int flags = ::fcntl(fd, F_GETFL);
        if (flags < 0 || ::fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
            ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return false;
#ifdef SO_NOSIGPIPE
        int one = 1;
        if (::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0) return false;
#endif
        return true;
    }

    [[nodiscard]] auto finish_connect(int fd, Deadline deadline) noexcept -> bool {
        if (!wait_ready(fd, POLLOUT, deadline)) return false;
        int error = 0;
        socklen_t length = sizeof(error);
        return ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0 && error == 0;
    }

    [[nodiscard]] auto send_all(int fd, std::string_view bytes, Deadline deadline) noexcept -> bool {
#ifdef MSG_NOSIGNAL
        constexpr int flags = MSG_NOSIGNAL;
#else
        constexpr int flags = 0;
#endif
        while (!bytes.empty()) {
            if (posix::Clock::now() >= deadline) return false;
            auto sent = ::send(fd, bytes.data(), bytes.size(), flags);
            if (sent > 0) bytes.remove_prefix(static_cast<std::size_t>(sent));
            else if (sent < 0 && errno == EINTR) continue;
            else if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                if (!wait_ready(fd, POLLOUT, deadline)) return false;
            } else return false;
        }
        return true;
    }

    // One command or reply per connection. Do not parse partial input on timeout.
    [[nodiscard]] auto read_line(int fd, std::size_t limit, Deadline deadline) -> std::optional<std::string> {
        std::string line;
        char chunk[256];
        while (posix::Clock::now() < deadline) {
            auto n = ::recv(fd, chunk, sizeof(chunk), 0);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                if (!wait_ready(fd, POLLIN, deadline)) return std::nullopt;
                continue;
            }
            if (n <= 0) return std::nullopt;
            std::string_view part(chunk, static_cast<std::size_t>(n));
            auto end = part.find('\n');
            line.append(part.substr(0, end));
            if (end != part.npos) {
                if (line.ends_with('\r')) line.pop_back();
                if (line.empty() || line.size() > limit || end + 1 != part.size()) return std::nullopt;
                return line;
            }
            if (line.size() > limit && !(line.size() == limit + 1 && line.back() == '\r')) return std::nullopt;
        }
        return std::nullopt;
    }
}
