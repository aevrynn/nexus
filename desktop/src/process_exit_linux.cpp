module;

#include <unistd.h>
#include <sys/syscall.h>

module desktop.posix_process;

import std;

namespace desktop::posix {
    auto open_exit_event(pid_t pid) noexcept -> int {
#ifdef SYS_pidfd_open
        return static_cast<int>(::syscall(SYS_pidfd_open, pid, 0));
#else
        return -1;
#endif
    }
}
