module;
#include <fcntl.h>
#include <unistd.h>

module cli.posix_pipe;

namespace cli {
    auto create_nonblock_cloexec_pipe(int (&fds)[2]) noexcept -> bool {
        return ::pipe2(fds, O_NONBLOCK | O_CLOEXEC) == 0;
    }
}
