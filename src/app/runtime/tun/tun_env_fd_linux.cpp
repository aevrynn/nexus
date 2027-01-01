module;
#include <cerrno>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

module cli.tun_enabled;
import std;

namespace cli::tun_enabled {
    auto receive_tun_fd_from_env_socket() -> std::expected<std::optional<int>, std::string> {
        char const* env = std::getenv("NEXUS_TUN_FD_SOCK");
        if (!env || env[0] == '\0') return std::optional<int>{};
        std::string_view path(env);
        sockaddr_un addr{};
        if (path.size() >= sizeof(addr.sun_path)) return std::unexpected("NEXUS_TUN_FD_SOCK path exceeds sun_path");
        addr.sun_family = AF_UNIX;
        std::ranges::copy(path, addr.sun_path);
        int const sock = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (sock < 0) return std::unexpected(std::string("NEXUS_TUN_FD_SOCK socket failed: ") + std::strerror(errno));
        struct CloseSock { int fd; ~CloseSock() { if (fd >= 0) ::close(fd); } } guard{sock};
        timeval tv{.tv_sec = 2, .tv_usec = 0};
        (void)::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (::connect(sock, reinterpret_cast<sockaddr const*>(&addr), sizeof(addr)) != 0)
            return std::unexpected(std::string("NEXUS_TUN_FD_SOCK connect failed: ") + std::strerror(errno));
        char req = 1;
        if (::send(sock, &req, 1, MSG_NOSIGNAL) != 1)
            return std::unexpected(std::string("NEXUS_TUN_FD_SOCK send failed: ") + std::strerror(errno));
        char resp = 0;
        iovec iov{&resp, 1};
        alignas(cmsghdr) std::array<char, CMSG_SPACE(sizeof(int) * 4)> cbuf{};
        msghdr msg{};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.data();
        msg.msg_controllen = cbuf.size();
        auto const n = ::recvmsg(sock, &msg, MSG_CMSG_CLOEXEC);
        if (n <= 0) return std::unexpected("NEXUS_TUN_FD_SOCK recvmsg failed");
        int received_fd = -1;
        for (cmsghdr* cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
                cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                std::size_t const count = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
                for (std::size_t i = 0; i < count; ++i) {
                    int fd = -1;
                    std::memcpy(&fd, CMSG_DATA(cm) + i * sizeof(int), sizeof(int));
                    if (received_fd < 0 && fd >= 0) received_fd = fd;
                    else if (fd >= 0) ::close(fd);
                }
            }
        }
        if (received_fd < 0) return std::unexpected("NEXUS_TUN_FD_SOCK yielded no TUN descriptor");
        return std::optional<int>{received_fd};
    }

    auto close_adopted_override_fd(int fd) noexcept -> void {
        if (fd >= 0) ::close(fd);
    }
}
