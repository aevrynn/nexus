export module cli.host_platform;
import std;

export namespace cli {
    [[nodiscard]] auto host_os_label() noexcept -> std::string_view;
    [[nodiscard]] auto default_tcp_splice_pipe_count() noexcept -> std::size_t;
}
