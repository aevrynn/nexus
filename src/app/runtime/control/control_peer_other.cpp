module cli.local_control;
import std;

namespace cli::control_detail {
    auto control_peer_uid(int) noexcept -> std::optional<std::uint32_t> {
        return {};
    }

    auto fill_control_random(std::span<std::uint8_t>) noexcept -> bool {
        return false;
    }
}
