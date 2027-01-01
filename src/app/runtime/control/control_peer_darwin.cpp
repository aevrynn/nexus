module;
#include <cstdlib>
#include <sys/ucred.h>
#include <unistd.h>

module cli.local_control;
import std;

namespace cli::control_detail {
    auto control_peer_uid(int fd) noexcept -> std::optional<std::uint32_t> {
        uid_t uid{};
        gid_t gid{};
        if (::getpeereid(fd, &uid, &gid) != 0 || uid == static_cast<uid_t>(-1)) return {};
        return static_cast<std::uint32_t>(uid);
    }

    auto fill_control_random(std::span<std::uint8_t> out) noexcept -> bool {
        ::arc4random_buf(out.data(), out.size());
        return true;
    }
}
