export module cli.posix_pipe;

export namespace cli {
    [[nodiscard]] auto create_nonblock_cloexec_pipe(int (&fds)[2]) noexcept -> bool;
}
