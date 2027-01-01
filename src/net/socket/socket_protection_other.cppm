export module net.socket_protection;
import std;
import capy;
import corosio;
import platform.socket_options;

export namespace net {
    template<class Socket>
    auto protect_async(Socket& socket, std::string const& path, platform::SocketDeadline deadline)
        -> capy::task<std::error_code> {
        (void)socket; (void)path; (void)deadline;
        co_return std::make_error_code(std::errc::operation_not_supported);
    }
}
