export module packet.tun_device;
import std;
export import packet;

export namespace packet {
    struct TunDeviceInfo {
        std::string name;
        std::uint16_t mtu = 1500;
    };

    enum class StubTunError { unsupported };
    using PlatformTunFailure = std::variant<StubTunError, std::error_code>;

    struct PlatformTun {
        [[nodiscard]] auto name() const noexcept -> std::string_view { return {}; }
    };

    inline constexpr bool tun_platform_native = false;

    [[nodiscard]] inline auto open_platform_tun(std::string_view, std::uint16_t)
        -> std::expected<PlatformTun, PlatformTunFailure> {
        return std::unexpected(StubTunError::unsupported);
    }

    [[nodiscard]] inline auto attach_platform_tun(int, bool, bool = false)
        -> std::expected<PlatformTun, PlatformTunFailure> {
        return std::unexpected(StubTunError::unsupported);
    }

    [[nodiscard]] inline auto platform_tun_info(PlatformTun const&, std::uint16_t mtu) -> TunDeviceInfo {
        return {{}, mtu};
    }
}
