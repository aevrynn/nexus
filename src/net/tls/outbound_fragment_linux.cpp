module;
#include <cstddef>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

module tls.outbound_fragment;
import std;
import platform.os_socket;

namespace tls::detail {
    auto tcp_handle_acked_all(std::uintptr_t handle) noexcept -> bool {
        if (handle == platform::kInvalidSocketHandle ||
            handle > static_cast<std::uintptr_t>(std::numeric_limits<int>::max()))
            return false;
        int const fd = static_cast<int>(handle);
        if (fd < 0) return false;
        struct tcp_info info{};
        socklen_t len = sizeof(info);
        return ::getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) == 0 &&
            len >= offsetof(struct tcp_info, tcpi_unacked) + sizeof(info.tcpi_unacked) &&
            info.tcpi_unacked == 0;
    }
}
