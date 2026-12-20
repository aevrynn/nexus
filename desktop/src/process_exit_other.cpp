module;

#include <unistd.h>

module desktop.posix_process;

import std;

namespace desktop::posix {
    auto open_exit_event(pid_t /*pid*/) noexcept -> int {
        return -1;
    }
}
