module;

#include <unistd.h>
#include <fcntl.h>
#include <sys/event.h>

module desktop.posix_process;

import std;

namespace desktop::posix {
    auto open_exit_event(pid_t pid) noexcept -> int {
        int fd = ::kqueue();
        if (fd < 0) return -1;
        struct kevent change{};
        EV_SET(&change, static_cast<std::uintptr_t>(pid), EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, nullptr);
        if (::fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || ::kevent(fd, &change, 1, nullptr, 0, nullptr) < 0) {
            ::close(fd);
            return -1;
        }
        return fd;
    }
}
