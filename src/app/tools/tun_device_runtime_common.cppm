// Shared non-platform TUN route plan parsing, pump failure classification, and non-Linux runtime template.
export module cli.tun_device_runtime_common;
import std;
import config;
import packet;
import packet.fd;
import packet.tun_network_plan;
import packet.tun_pump;
import platform.tun_bridge;
import cli.tun_redirect_config;

export namespace cli::tun_enabled {
    struct PumpStepSummary {
        bool input_delivered = false, output_delivered = false, fatal_error = false;
        std::string error_detail;
    };

    namespace detail {
        [[nodiscard]] inline auto parse_tun_route_input(config::TunInbound const& cfg)
            -> std::expected<packet::TunRoutePlanInput, std::string> {
            packet::TunRoutePlanInput in{
                .mtu = cfg.mtu, .auto_route = cfg.auto_route, .route_exclude_private = cfg.route_exclude_private};
            if (cfg.inet4_address) {
                auto p = packet::parse_tun_cidr(*cfg.inet4_address);
                if (!p || p->family != 4) return std::unexpected("invalid inet4-address");
                in.inet4 = *p;
            }
            if (cfg.inet6_address) {
                auto p = packet::parse_tun_cidr(*cfg.inet6_address);
                if (!p || p->family != 6) return std::unexpected("invalid inet6-address");
                in.inet6 = *p;
            }
            for (auto const& text : cfg.route_includes) {
                auto p = packet::parse_tun_cidr(text, true);
                if (!p) return std::unexpected("invalid TUN route-include: " + text);
                in.includes.push_back(*p);
            }
            for (auto const& text : cfg.route_excludes) {
                auto p = packet::parse_tun_cidr(text);
                if (!p) return std::unexpected("invalid TUN route-exclude: " + text);
                in.excludes.push_back(*p);
            }
            return in;
        }

        inline auto is_fatal_io_error(std::error_code ec) noexcept -> bool {
            return ec == std::errc::bad_file_descriptor || ec == std::errc::no_such_device ||
                   ec == std::errc::no_such_device_or_address || ec == std::errc::broken_pipe ||
                   ec == std::errc::io_error || ec == std::errc::not_connected ||
                   ec == std::errc::network_down || ec == std::errc::permission_denied;
        }

        template<class T> inline auto classify_tun_failure(T const& val, std::string& detail) -> bool {
            if constexpr (std::same_as<T, std::error_code>) {
                if (!is_fatal_io_error(val)) return false;
                detail = "TUN device I/O error: " + val.message();
                return true;
            } else if constexpr (std::same_as<T, platform::TunBridgeError>) {
                if (val == platform::TunBridgeError::closed) { detail = "TUN bridge closed"; return true; }
                return false;
            } else if constexpr (std::same_as<T, packet::FdError>) {
                if (val == packet::FdError::end_of_file || val == packet::FdError::invalid_fd) {
                    detail = "TUN device closed"; return true;
                }
                return false;
            } else if constexpr (std::same_as<T, packet::TunPumpError>) {
                if (val == packet::TunPumpError::invalid_device) { detail = "TUN device invalid"; return true; }
                return false;
            } else if constexpr (requires { std::visit([](auto const&) {}, val); }) {
                return std::visit([&](auto const& inner) { return classify_tun_failure(inner, detail); }, val);
            } else {
                return false;
            }
        }

        template<class Step> inline auto summarize_step(Step const& s) -> PumpStepSummary {
            PumpStepSummary out{s.input_delivered, s.output_delivered, false, {}};
            if (s.input_error && classify_tun_failure(*s.input_error, out.error_detail)) out.fatal_error = true;
            else if (s.output_error && classify_tun_failure(*s.output_error, out.error_detail)) out.fatal_error = true;
            return out;
        }

        template<class Traits>
        struct PlatformTunDeviceRuntime {
            using Device = typename Traits::Device;
            std::optional<Device> platform_tun;
            std::shared_ptr<platform::ExternalTunBridge> bridge;
            std::optional<packet::TunDevicePump<platform::ExternalTunBridge>> bridge_pump;
            std::optional<packet::TunDevicePump<Device>> dev_pump;
            std::optional<typename Traits::Network> network;
            std::string active_name;

            [[nodiscard]] auto device_name() const noexcept -> std::string_view { return active_name; }
            [[nodiscard]] auto native_fd() const noexcept -> int { return Traits::native_fd(platform_tun); }
            [[nodiscard]] auto read_wait_handle() const noexcept -> void* { return Traits::read_wait_handle(platform_tun); }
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

            [[nodiscard]] auto start_other_device(config::TunInbound const& cfg, packet::MemoryLink& link,
                std::optional<Device> supplied) -> std::expected<std::string, std::string> {
                if (supplied) platform_tun.emplace(std::move(*supplied));
                else {
                    auto t = Traits::open_device(cfg.interface_name, cfg.mtu);
                    if (!t) return std::unexpected("failed creating platform TUN device " + cfg.interface_name);
                    platform_tun.emplace(std::move(*t));
                }
                active_name = Traits::device_info_name(*platform_tun, cfg.mtu);
                if (cfg.auto_route || cfg.inet4_address || cfg.inet6_address) {
                    auto plan = Traits::build_plan(cfg);
                    if (!plan) return std::unexpected(plan.error());
                    network.emplace();
                    if (auto st = Traits::start_network(*network, *platform_tun, active_name, *plan); !st)
                        return std::unexpected(std::string(Traits::kStartErrorPrefix) + st.error().message());
                }
                auto p = packet::TunDevicePump<Device>::create(*platform_tun, link, cfg.mtu);
                if (!p) return std::unexpected("failed initializing platform TUN pump");
                dev_pump.emplace(std::move(*p));
                return active_name;
            }

            template<class Server>
            [[nodiscard]] auto start_platform_device(Server& routing, Server& parent, config::TunInbound const& cfg,
                TunRedirectConfig const&, packet::MemoryLink& link,
                std::optional<Device> supplied) -> std::expected<std::string, std::string> {
                routing.inherit_routing(parent, 0, 1, cfg.socket_mark);
                if (auto ok = routing.prepare_routing(1, false); !ok) return std::unexpected(ok.error().message());
                if (auto ok = routing.activate_context(); !ok) return std::unexpected(ok.error().message());
                return start_other_device(cfg, link, std::move(supplied));
            }

            [[nodiscard]] auto activate_strict_policy() -> std::expected<void, std::string> { return {}; }

            [[nodiscard]] auto update_route_sets(config::TunInbound const& next_cfg) -> std::expected<void, std::string> {
                if (bridge_pump) return {};
                if (network || next_cfg.auto_route || next_cfg.inet4_address || next_cfg.inet6_address)
                    return std::unexpected(Traits::kLiveUpdateUnsupported);
                return {};
            }

            template<class Validator> [[nodiscard]] auto step(Validator validator, void* ctx) -> PumpStepSummary {
                if (bridge_pump) return summarize_step(bridge_pump->step(validator, ctx));
                if (dev_pump) return summarize_step(dev_pump->step(validator, ctx));
                return {};
            }

            [[nodiscard]] auto poll_policy() -> std::expected<bool, std::string_view> { return true; }

            auto release(std::string&, bool&) noexcept -> void {
                bridge_pump.reset(); bridge.reset();
                dev_pump.reset();
                if (network) { network->stop(); network.reset(); }
                if (platform_tun) { platform_tun->close(); platform_tun.reset(); }
            }
        };
    }
}
