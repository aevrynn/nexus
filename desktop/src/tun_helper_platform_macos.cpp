module;

#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <notify.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

module desktop.tun_helper_protocol;

import std;
import desktop.posix_process;

#include "tun_helper_macos_impl.hpp"

namespace desktop {
    auto tun_helper_rpc(TunHelperCommand cmd, int timeout_ms) -> TunHelperReply {
        TunHelperReply err{};
        int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) { err.detail = "socket() failed"; return err; }
        (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
        struct timeval tv{};
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        struct sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        if (kMacTunHelperSocketPath.size() >= sizeof(addr.sun_path)) {
            ::close(fd);
            err.detail = "socket path too long";
            return err;
        }
        std::memcpy(addr.sun_path, kMacTunHelperSocketPath.data(), kMacTunHelperSocketPath.size());
        if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
            err.detail = "helper socket unavailable";
            ::close(fd);
            return err;
        }
        uid_t peer_uid = static_cast<uid_t>(-1);
        gid_t peer_gid = static_cast<gid_t>(-1);
        if (::getpeereid(fd, &peer_uid, &peer_gid) != 0 || peer_uid != 0) {
            err.detail = "helper socket peer is not root";
            ::close(fd);
            return err;
        }
        std::string req(format_tun_helper_request(cmd));
        req.push_back('\n');
        std::size_t sent = 0;
        while (sent < req.size()) {
            auto n = ::send(fd, req.data() + sent, req.size() - sent, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { ::close(fd); err.detail = "helper socket send failed"; return err; }
            sent += static_cast<std::size_t>(n);
        }
        std::string resp;
        char buf[256];
        while (resp.size() < kTunHelperMaxReplyBytes) {
            auto n = ::recv(fd, buf, sizeof(buf), 0);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            resp.append(buf, static_cast<std::size_t>(n));
            if (resp.contains('\n')) break;
        }
        ::close(fd);
        return parse_tun_helper_reply(resp);
    }
}
