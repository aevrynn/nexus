module;

#include <cerrno>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <malloc/malloc.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

module desktop.os;

import std;

namespace desktop::os {
    auto suspended_time() noexcept -> std::optional<std::chrono::milliseconds> {
        timespec continuous{}, awake{};
        if (::clock_gettime(CLOCK_MONOTONIC_RAW, &continuous) || ::clock_gettime(CLOCK_UPTIME_RAW, &awake))
            return std::nullopt;
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::seconds(continuous.tv_sec - awake.tv_sec) +
            std::chrono::nanoseconds(continuous.tv_nsec - awake.tv_nsec));
    }
    auto current_host_os() noexcept -> HostOs { return HostOs::macos; }
    auto current_platform_name() noexcept -> std::string_view { return "desktop-macos"; }

    auto current_executable_dir() -> std::filesystem::path {
        std::uint32_t sz = 0;
        (void)::_NSGetExecutablePath(nullptr, &sz);
        if (sz > 0) {
            std::string buf(sz, '\0');
            if (::_NSGetExecutablePath(buf.data(), &sz) == 0) {
                std::error_code ec;
                auto p = std::filesystem::weakly_canonical(std::filesystem::path(buf.c_str()), ec);
                if (!ec && !p.empty()) return p.parent_path();
            }
        }
        return std::filesystem::current_path();
    }

    auto reclaim_os_heap() noexcept -> void {
        (void)::malloc_zone_pressure_relief(nullptr, 0);
    }

    auto open_folder_in_os(std::filesystem::path const& dir) -> std::expected<void, std::string> {
        return detail::spawn_detached_posix_open("open", dir, false);
    }

    auto copy_text_to_clipboard(std::string const& text) -> bool {
        if (text.empty()) return false;
        char const* const pbcopy_argv[] = {"pbcopy", nullptr};
        return detail::run_posix_clipboard_write(pbcopy_argv, text);
    }

    auto read_text_from_clipboard() -> std::string {
        char const* const pbpaste_argv[] = {"pbpaste", nullptr};
        return detail::run_posix_clipboard_read(pbpaste_argv);
    }

    auto accept_unix_same_uid(int listen_fd, std::uint32_t expected_uid) -> UnixAcceptResult {
        int c = ::accept(listen_fd, nullptr, nullptr);
        if (c < 0) return {-1, errno == EINTR};
        (void)::fcntl(c, F_SETFD, FD_CLOEXEC);
        uid_t euid = 0;
        gid_t egid = 0;
        if (::getpeereid(c, &euid, &egid) != 0 || static_cast<std::uint32_t>(euid) != expected_uid) {
            ::close(c);
            return {-1, true};
        }
        return {c, false};
    }
}
