module;

#include <cerrno>
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

module desktop.tun_helper_protocol;

import std;
import desktop.tun_helper_socket;

namespace desktop {
    auto tun_helper_rpc(TunHelperCommand cmd, int timeout_ms) -> TunHelperReply {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        if (kMacTunHelperSocketPath.size() >= sizeof(addr.sun_path)) return {false, false, 0, "socket path too long"};
        std::memcpy(addr.sun_path, kMacTunHelperSocketPath.data(), kMacTunHelperSocketPath.size());

        int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) return {false, false, 0, "socket() failed"};
        auto exchange = [&]() -> TunHelperReply {
            if (!helper_socket::prepare(fd)) return {false, false, 0, "helper socket setup failed"};
            if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 &&
                (errno != EINPROGRESS || !helper_socket::finish_connect(fd, deadline))) {
                return {false, false, 0, "helper socket unavailable"};
            }
            uid_t uid{};
            gid_t gid{};
            if (::getpeereid(fd, &uid, &gid) != 0 || uid != 0) return {false, false, 0, "helper socket peer is not root"};
            std::string req(format_tun_helper_request(cmd));
            req.push_back('\n');
            if (!helper_socket::send_all(fd, req, deadline)) return {false, false, 0, "helper socket send failed"};
            auto reply = helper_socket::read_line(fd, kTunHelperMaxReplyBytes, deadline);
            if (!reply) return {false, false, 0, "missing or invalid helper reply"};
            return parse_tun_helper_reply(*reply);
        };
        auto result = exchange();
        ::close(fd);
        return result;
    }
}
