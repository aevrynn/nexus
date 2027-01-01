module tls.corosio_application_io;

namespace tls::detail {
    auto supports_nonblock_recv_fast_path() noexcept -> bool { return false; }
}
