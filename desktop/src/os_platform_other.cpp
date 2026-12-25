module;

#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

module desktop.os;

import std;

namespace desktop::os {
    auto suspended_time() noexcept -> std::optional<std::chrono::milliseconds> { return std::nullopt; }
    auto current_host_os() noexcept -> HostOs { return HostOs::other; }
    auto current_platform_name() noexcept -> std::string_view { return "desktop-linux"; }

    auto current_executable_dir() -> std::filesystem::path {
        return std::filesystem::current_path();
    }

    auto reclaim_os_heap() noexcept -> void {}

    auto open_folder_in_os(std::filesystem::path const& dir) -> std::expected<void, std::string> {
        return detail::spawn_detached_posix_open("xdg-open", dir, true);
    }

    auto copy_text_to_clipboard(std::string const& text) -> bool {
        return detail::copy_text_to_x11_wayland_clipboard(text);
    }

    auto read_text_from_clipboard() -> std::string {
        return detail::read_text_from_x11_wayland_clipboard();
    }

    auto accept_unix_same_uid(int listen_fd, std::uint32_t expected_uid) -> UnixAcceptResult {
        (void)expected_uid;
        int c = ::accept(listen_fd, nullptr, nullptr);
        if (c < 0) return {-1, errno == EINTR};
        (void)::fcntl(c, F_SETFD, FD_CLOEXEC);
        return {c, false};
    }
}
