// macOS / iOS TUN device runtime (utun + DarwinTunNetwork + ExternalTunBridge).
export module cli.tun_device_runtime;
import std;
import config;
import packet.tun_device;
import packet.tun_network_darwin;
import packet.tun_network_plan;
export import cli.tun_device_runtime_common;

export namespace cli::tun_enabled {
    [[nodiscard]] inline auto build_tun_route_plan(config::TunInbound const& cfg)
        -> std::expected<packet::TunRoutePlan, std::string> {
        auto in = detail::parse_tun_route_input(cfg);
        if (!in) return std::unexpected(in.error());
        return packet::plan_darwin_tun_network(*in, cfg.interface_name);
    }

    namespace detail {
        struct DarwinTunTraits {
            using Device = packet::PlatformTun;
            using Network = packet::DarwinTunNetwork;
            static constexpr char const* kStartErrorPrefix = "failed configuring Darwin utun routes: ";
            static constexpr char const* kLiveUpdateUnsupported = "live TUN route-set update is not supported on macOS; restart required";
            static auto open_device(std::string_view name, std::uint16_t mtu) { return packet::open_platform_tun(name, mtu); }
            static auto device_info_name(Device const& d, std::uint16_t mtu) { return packet::platform_tun_info(d, mtu).name; }
            static auto native_fd(std::optional<Device> const& t) noexcept -> int { return t ? t->native_handle() : -1; }
            static auto read_wait_handle(std::optional<Device> const&) noexcept -> void* { return nullptr; }
            static auto build_plan(config::TunInbound const& cfg) { return build_tun_route_plan(cfg); }
            static auto start_network(Network& net, Device const&, std::string_view name, packet::TunRoutePlan const& plan) {
                return net.start(name, plan);
            }
        };
    }

    using TunDeviceRuntime = detail::PlatformTunDeviceRuntime<detail::DarwinTunTraits>;
}
