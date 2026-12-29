module;
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/fs.h>

module state.file;

namespace state::detail {
    auto rename_dir_noreplace_raw(NativeHandle dir, char const* from, char const* to) noexcept -> int {
        return static_cast<int>(::syscall(SYS_renameat2, dir, from, dir, to, RENAME_NOREPLACE));
    }
}
