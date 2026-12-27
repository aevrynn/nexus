// Generic non-Linux/non-Apple/non-Windows TUN device runtime (ExternalTunBridge only).
export module cli.tun_device_runtime;
import std;
import config;
import packet;
import packet.tun_device;
import packet.tun_network_plan;
import packet.tun_pump;
import platform.tun_bridge;
import cli.tun_redirect_config;
export import cli.tun_device_runtime_common;

export namespace cli::tun_enabled {
    [[nodiscard]] inline auto build_tun_route_plan(config::TunInbound const& cfg)
        -> std::expected<packet::TunRoutePlan, std::string> {
        auto in = detail::parse_tun_route_input(cfg);
        if (!in) return std::unexpected(in.error());
        return packet::plan_cross_platform_tun_routes(*in);
    }

    struct TunDeviceRuntime {
        std::shared_ptr<platform::ExternalTunBridge> bridge;
        std::optional<packet::TunDevicePump<platform::ExternalTunBridge>> bridge_pump;
        std::string active_name;

        [[nodiscard]] auto device_name() const noexcept -> std::string_view { return active_name; }
        [[nodiscard]] auto native_fd() const noexcept -> int { return -1; }
        [[nodiscard]] auto read_wait_handle() const noexcept -> void* { return nullptr; }
        [[nodiscard]] auto uring_fd() const noexcept -> int { return -1; }
        [[nodiscard]] auto has_uring_rx() const noexcept -> bool { return false; }
        [[nodiscard]] auto policy_fd() const noexcept -> int { return -1; }
        [[nodiscard]] auto has_policy_health() const noexcept -> bool { return false; }

        [[nodiscard]] auto start_bridge(std::shared_ptr<platform::ExternalTunBridge> b,
            packet::MemoryLink& link, std::uint16_t mtu) -> std::expected<std::string, std::string> {
            if (!b) return std::unexpected("TUN bridge handle is null");
            auto p = packet::TunDevicePump<platform::ExternalTunBridge>::create(*b, link, mtu);
            if (!p) return std::unexpected("failed initializing TUN bridge pump");
            bridge = std::move(b); bridge_pump.emplace(std::move(*p));
            return active_name = std::string(bridge->device_name());
        }

        [[nodiscard]] auto start_other_device(config::TunInbound const&, packet::MemoryLink&,
            std::optional<packet::PlatformTun>) -> std::expected<std::string, std::string> {
            return std::unexpected("native TUN device is unsupported on this platform; supply an ExternalTunBridge");
        }

        template<class Server>
        [[nodiscard]] auto start_platform_device(Server& routing, Server& parent, config::TunInbound const& cfg,
            TunRedirectConfig const&, packet::MemoryLink& link,
            std::optional<packet::PlatformTun> supplied) -> std::expected<std::string, std::string> {
            routing.inherit_routing(parent, 0, 1, cfg.socket_mark);
            if (auto ok = routing.prepare_routing(1, false); !ok) return std::unexpected(ok.error().message());
            if (auto ok = routing.activate_context(); !ok) return std::unexpected(ok.error().message());
            return start_other_device(cfg, link, std::move(supplied));
        }

        [[nodiscard]] auto activate_strict_policy() -> std::expected<void, std::string> { return {}; }

        [[nodiscard]] auto update_route_sets(config::TunInbound const& next_cfg) -> std::expected<void, std::string> {
            if (bridge_pump) return {};
            if (next_cfg.auto_route || next_cfg.inet4_address || next_cfg.inet6_address)
                return std::unexpected("live TUN route-set update is not supported on this platform; restart required");
            return {};
        }

        template<class Validator> [[nodiscard]] auto step(Validator validator, void* ctx) -> PumpStepSummary {
            if (bridge_pump) return detail::summarize_step(bridge_pump->step(validator, ctx));
            return {};
        }

        [[nodiscard]] auto poll_policy() -> std::expected<bool, std::string_view> { return true; }

        auto release(std::string&, bool&) noexcept -> void {
            bridge_pump.reset(); bridge.reset();
        }
    };
}
