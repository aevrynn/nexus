module;
#include <cerrno>
#include <sys/socket.h>
module platform.udp_batch;
import std;

namespace platform::detail {
    auto gso_unsupported_error(int err) noexcept -> bool {
        return err == EIO || err == EINVAL || err == EOPNOTSUPP || err == ENOPROTOOPT || err == EMSGSIZE;
    }

    auto gso_would_block_error(int err) noexcept -> bool {
        return err == EAGAIN || err == EWOULDBLOCK;
    }

    auto gso_error_code(int err) noexcept -> std::error_code {
        return {err, std::generic_category()};
    }
}

namespace platform {
    auto tune_udp_buffers(int fd, std::size_t target_bytes) noexcept -> void {
        if (fd < 0 || target_bytes == 0) return;
        std::array<std::size_t, 3> const candidates{target_bytes, 2 * 1024 * 1024, 1024 * 1024};
        for (int opt : {SO_RCVBUF, SO_SNDBUF}) {
            for (auto sz : candidates) {
                if (sz > target_bytes) continue;
                int val = static_cast<int>(std::min<std::size_t>(sz, static_cast<std::size_t>(std::numeric_limits<int>::max() / 2)));
                if (::setsockopt(fd, SOL_SOCKET, opt, &val, sizeof(val)) == 0) break;
            }
        }
    }
}
