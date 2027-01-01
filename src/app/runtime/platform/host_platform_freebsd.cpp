module cli.host_platform;
import std;

namespace cli {
    auto host_os_label() noexcept -> std::string_view {
        return "freebsd";
    }

    auto default_tcp_splice_pipe_count() noexcept -> std::size_t {
        return 0u;
    }
}
