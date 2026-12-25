module;

#include <cerrno>
#include <limits.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

module desktop.os;

import std;

namespace desktop::os {
    auto suspended_time() noexcept -> std::optional<std::chrono::milliseconds> {
        timespec continuous{}, awake{};
        if (::clock_gettime(CLOCK_BOOTTIME, &continuous) || ::clock_gettime(CLOCK_MONOTONIC, &awake))
            return std::nullopt;
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::seconds(continuous.tv_sec - awake.tv_sec) +
            std::chrono::nanoseconds(continuous.tv_nsec - awake.tv_nsec));
    }
    auto current_host_os() noexcept -> HostOs { return HostOs::linux_os; }
    auto current_platform_name() noexcept -> std::string_view { return "desktop-linux"; }

    auto current_executable_dir() -> std::filesystem::path {
        char buf[PATH_MAX]{};
        auto n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
        if (n > 0) {
            buf[n] = '\0';
            return std::filesystem::path(buf).parent_path();
        }
        return std::filesystem::current_path();
    }

    auto reclaim_os_heap() noexcept -> void {
#ifdef __GLIBC__
        (void)::malloc_trim(0);
#endif
    }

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
        int c = ::accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
        if (c < 0) return {-1, errno == EINTR};
#ifdef SO_PEERCRED
        ucred cred{};
        socklen_t clen = sizeof(cred);
        if (::getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
            static_cast<std::uint32_t>(cred.uid) != expected_uid) {
            ::close(c);
            return {-1, true};
        }
#else
        (void)expected_uid;
#endif
        return {c, false};
    }
}
