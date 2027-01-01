module;
#include <fcntl.h>
#include <unistd.h>

module cli.posix_pipe;

namespace cli {
    auto create_nonblock_cloexec_pipe(int (&fds)[2]) noexcept -> bool {
        if (::pipe(fds) != 0) return false;
        for (int fd : fds) {
            int const fl = ::fcntl(fd, F_GETFL, 0);
            if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0 ||
                ::fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
                ::close(fds[0]);
                ::close(fds[1]);
                fds[0] = -1;
                fds[1] = -1;
                return false;
            }
        }
        return true;
    }
}
