module cli.host_platform;
import std;
import platform.platform_defaults;

namespace cli {
    auto host_os_label() noexcept -> std::string_view {
        return platform::host_os_name();
    }

    auto default_tcp_splice_pipe_count() noexcept -> std::size_t {
        return 64u;
    }
}
