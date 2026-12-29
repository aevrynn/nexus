// Keep SCM_RIGHTS and the acknowledgement on the socket's executor.
module;
#ifdef __linux__
#include <cerrno>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#endif
export module net.socket_protection;
import std;
import capy;
import corosio;
import platform.socket_options;

export namespace net {
    template<class Socket>
    auto protect_async(Socket& socket, std::string const& path, platform::SocketDeadline deadline)
        -> capy::task<std::error_code> {
#ifdef __linux__
        using Clock = std::chrono::steady_clock;
        auto timeout = std::make_error_code(std::errc::timed_out);
        auto canceled = std::make_error_code(std::errc::operation_canceled);
        deadline = std::min(deadline, Clock::now() + std::chrono::milliseconds(250));
        if (Clock::now() >= deadline) co_return timeout;
        auto stop = co_await capy::this_coro::stop_token;
        if (stop.stop_requested() || !socket.is_open()) co_return canceled;
        auto [invalid, address] = corosio::make_local_endpoint(path);
        if (invalid) co_return invalid;
        // A session can close its socket while the control connection awaits.
        // A duplicated descriptor keeps the original file description alive.
        struct Guard {
            int fd;
            ~Guard() { if (fd >= 0) ::close(fd); }
        } held{::fcntl(socket.native_handle(), F_DUPFD_CLOEXEC, 0)};
        if (held.fd < 0) co_return std::error_code(errno, std::generic_category());
        corosio::local_stream_socket control(socket.context());
        auto [failed] = co_await corosio::timeout(control.connect(address), deadline);
        if (failed) co_return failed;
        for (;;) {
            if (stop.stop_requested() || !socket.is_open()) co_return canceled;
            if (Clock::now() >= deadline) co_return timeout;
            auto error = platform::send_protect_request(control.native_handle(), held.fd);
            if (!error) break;
            if (error == std::errc::interrupted) continue;
            if (error != std::errc::resource_unavailable_try_again) co_return error;
            auto [ec] = co_await corosio::timeout(control.wait(corosio::wait_type::write), deadline);
            if (ec) co_return ec;
        }
        unsigned char ack = 1;
        auto [ec, n] = co_await corosio::timeout(control.read_some(capy::mutable_buffer(&ack, 1)), deadline);
        if (stop.stop_requested() || !socket.is_open()) co_return canceled;
        if (Clock::now() >= deadline || capy::is_timeout(ec)) co_return timeout;
        if (ec || n != 1 || ack != 0) co_return std::make_error_code(std::errc::permission_denied);
        co_return std::error_code{};
#else
        (void)socket; (void)path; (void)deadline;
        co_return std::make_error_code(std::errc::operation_not_supported);
#endif
    }
}
