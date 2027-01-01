module relay;
import std;
import corosio;

namespace relay {
    class TransparentUdp {};

    auto Server::start_transparent_udp(corosio::endpoint, bool) -> std::error_code {
        return std::make_error_code(std::errc::operation_not_supported);
    }

    auto Server::poll_transparent_udp() -> void {}

    auto Server::stop_transparent_udp() noexcept -> void {}
}
