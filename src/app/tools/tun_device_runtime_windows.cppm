// Windows TUN device runtime (Wintun + WindowsTunNetwork + ExternalTunBridge).
export module cli.tun_device_runtime;
import std;
import config;
import packet.tun_device;
import packet.tun_network_plan;
import packet.tun_network_windows;
export import cli.tun_device_runtime_common;

export namespace cli::tun_enabled {
    [[nodiscard]] inline auto build_tun_route_plan(config::TunInbound const& cfg)
        -> std::expected<packet::TunRoutePlan, std::string> {
        auto in = detail::parse_tun_route_input(cfg);
        if (!in) return std::unexpected(in.error());
        return packet::plan_windows_tun_network(*in);
    }

    namespace detail {
        struct WindowsTunTraits {
            using Device = packet::PlatformTun;
            using Network = packet::WindowsTunNetwork;
            static constexpr char const* kStartErrorPrefix = "failed configuring Windows TUN network: ";
            static constexpr char const* kLiveUpdateUnsupported = "live TUN route-set update is not supported on Windows; restart required";
            static auto open_device(std::string_view name, std::uint16_t mtu) { return packet::open_platform_tun(name, mtu); }
            static auto device_info_name(Device const& d, std::uint16_t mtu) { return packet::platform_tun_info(d, mtu).name; }
            static auto native_fd(std::optional<Device> const&) noexcept -> int { return -1; }
            static auto read_wait_handle(std::optional<Device> const& t) noexcept -> void* { return t ? t->read_wait_handle() : nullptr; }
            static auto build_plan(config::TunInbound const& cfg) { return build_tun_route_plan(cfg); }
            static auto start_network(Network& net, Device const& t, std::string_view, packet::TunRoutePlan const& plan) {
                return net.start(t.luid(), plan);
            }
        };
    }

    using TunDeviceRuntime = detail::PlatformTunDeviceRuntime<detail::WindowsTunTraits>;
}
