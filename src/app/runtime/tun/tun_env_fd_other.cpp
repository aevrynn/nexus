module cli.tun_enabled;
import std;

namespace cli::tun_enabled {
    auto receive_tun_fd_from_env_socket() -> std::expected<std::optional<int>, std::string> {
        return std::optional<int>{};
    }

    auto close_adopted_override_fd(int) noexcept -> void {}
}
