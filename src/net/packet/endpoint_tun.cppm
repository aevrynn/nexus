// Cross-platform OS TUN abstraction and route planner for top-level L3 endpoints.
module;
#include <proxy/proxy_macros.h>
export module packet.endpoint_tun;
import std;
import platform.ip_address;
import proxy.v4;
export import packet.tun_network_plan;

export namespace packet {
    struct EndpointTunConfig {
        std::string interface_name;
        std::uint16_t mtu = 1400;
        std::vector<std::string> addresses;
        std::vector<std::string> include_routes;
        std::vector<std::string> exclude_routes;
        std::vector<std::string> optional_exclude_routes;
        std::vector<std::string> lan_bypass_routes;
        bool auto_route = false;
        bool exclude_private = false;
        auto operator==(EndpointTunConfig const&) const -> bool = default;
    };

    enum class EndpointTunWaitResult { readable, woken, timeout, error };
    // An event-only wait is interrupted by packet arrival, wake() or close().
    // Its owner must signal wake before joining a reader thread.
    inline constexpr auto tun_wait_forever=std::chrono::milliseconds::max();
    [[nodiscard]] constexpr auto tun_poll_timeout(std::chrono::milliseconds timeout) noexcept -> int {
        if (timeout==tun_wait_forever) return -1;
        return static_cast<int>(std::clamp<std::chrono::milliseconds::rep>(timeout.count(),0,std::numeric_limits<int>::max()));
    }

    PRO_DEF_MEM_DISPATCH(TunReadPacket, read_packet);
    PRO_DEF_MEM_DISPATCH(TunWritePacket, write_packet);
    PRO_DEF_MEM_DISPATCH(TunWaitReadable, wait_readable);
    PRO_DEF_MEM_DISPATCH(TunWake, wake);
    PRO_DEF_MEM_DISPATCH(TunReconfigure, reconfigure);
    PRO_DEF_MEM_DISPATCH(TunNativeFd, native_fd);
    PRO_DEF_MEM_DISPATCH(TunDeviceName, device_name);
    PRO_DEF_MEM_DISPATCH(TunAppliedConfig, applied_config);
    PRO_DEF_MEM_DISPATCH(TunHealthy, healthy);
    PRO_DEF_MEM_DISPATCH(TunDrained, drained);
    PRO_DEF_MEM_DISPATCH(TunNeedsReconfigure, needs_reconfigure_when_unchanged);
    PRO_DEF_MEM_DISPATCH(TunActiveExcludes, active_excludes);
    PRO_DEF_MEM_DISPATCH(TunClose, close);

    struct EndpointTunFacade : pro::facade_builder
        ::add_convention<TunReadPacket, std::expected<std::optional<std::size_t>, std::error_code>(std::span<std::uint8_t>)>
        ::add_convention<TunWritePacket, std::expected<void, std::error_code>(std::span<std::uint8_t const>)>
        ::add_convention<TunWaitReadable, EndpointTunWaitResult(std::chrono::milliseconds)>
        ::add_convention<TunWake, void() noexcept>
        ::add_convention<TunReconfigure,
            std::expected<void, std::string>(EndpointTunConfig const&),
            std::expected<void, std::string>(EndpointTunConfig&&, TunRoutePlan*)>
        ::add_convention<TunNativeFd, int() const noexcept>
        ::add_convention<TunDeviceName, std::string_view() const noexcept>
        ::add_convention<TunAppliedConfig, EndpointTunConfig const&() const noexcept>
        ::add_convention<TunHealthy, bool() const noexcept>
        ::add_convention<TunDrained, bool() const noexcept>
        ::add_convention<TunNeedsReconfigure, bool() const noexcept>
        ::add_convention<TunActiveExcludes, std::optional<std::vector<TunCidr>>() const>
        ::add_convention<TunClose, void() noexcept>
        ::build {};
    using EndpointTunPort = pro::proxy<EndpointTunFacade>;

    struct EndpointTunBackendFacade : pro::facade_builder
        ::add_convention<TunReadPacket, std::expected<std::optional<std::size_t>, std::error_code>(std::span<std::uint8_t>)>
        ::add_convention<TunWritePacket, std::expected<void, std::error_code>(std::span<std::uint8_t const>)>
        ::add_convention<TunWaitReadable, EndpointTunWaitResult(std::chrono::milliseconds)>
        ::add_convention<TunWake, void() noexcept>
        ::add_convention<TunReconfigure, std::expected<void, std::string>(EndpointTunConfig const&, TunRoutePlan const&)>
        ::add_convention<TunNativeFd, int() const noexcept>
        ::add_convention<TunDeviceName, std::string_view() const noexcept>
        ::add_convention<TunHealthy, bool() const noexcept>
        ::add_convention<TunDrained, bool() const noexcept>
        ::add_convention<TunNeedsReconfigure, bool() const noexcept>
        ::add_convention<TunActiveExcludes, std::optional<std::vector<TunCidr>>() const>
        ::add_convention<TunClose, void() noexcept>
        ::build {};

    [[nodiscard]] auto valid_endpoint_tun_name(std::string_view name) noexcept -> bool;
    [[nodiscard]] auto build_endpoint_tun_route_plan(EndpointTunConfig const& cfg)
        -> std::expected<TunRoutePlan, std::string>;
    [[nodiscard]] auto has_physical_underlay_route(std::uint8_t family,
        std::array<std::uint8_t, 16> const& address) noexcept -> std::optional<bool>;

    class EndpointSystemTunDevice final {
    public:
        using Backend = pro::proxy<EndpointTunBackendFacade>;

    private:
        Backend backend_;
        EndpointTunConfig config_;
        bool config_valid_ = true;

        explicit EndpointSystemTunDevice(EndpointTunConfig cfg) noexcept : config_(std::move(cfg)) {}

    public:
        ~EndpointSystemTunDevice() { close(); }
        EndpointSystemTunDevice(EndpointSystemTunDevice const&) = delete;
        auto operator=(EndpointSystemTunDevice const&) -> EndpointSystemTunDevice& = delete;

        // A caller tracking its own route snapshot can take the validated
        // plan on success. Actual bypass routes still come from active_excludes.
        [[nodiscard]] static auto open(EndpointTunConfig cfg, bool* cleanup_drained_out = nullptr,
                                       TunRoutePlan* applied_plan = nullptr)
            -> std::expected<EndpointTunPort, std::string>;

        [[nodiscard]] auto read_packet(std::span<std::uint8_t> out)
            -> std::expected<std::optional<std::size_t>, std::error_code> {
            return backend_ ? backend_->read_packet(out)
                            : std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        }
        [[nodiscard]] auto write_packet(std::span<std::uint8_t const> ip_packet)
            -> std::expected<void, std::error_code> {
            return backend_ ? backend_->write_packet(ip_packet)
                            : std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        }
        [[nodiscard]] auto wait_readable(std::chrono::milliseconds timeout) -> EndpointTunWaitResult {
            return backend_ ? backend_->wait_readable(timeout) : EndpointTunWaitResult::error;
        }
        auto wake() noexcept -> void { if (backend_) backend_->wake(); }
        [[nodiscard]] auto reconfigure(EndpointTunConfig cfg, TunRoutePlan* applied_plan = nullptr)
            -> std::expected<void, std::string>;
        [[nodiscard]] auto native_fd() const noexcept -> int { return backend_ ? backend_->native_fd() : -1; }
        [[nodiscard]] auto device_name() const noexcept -> std::string_view {
            return backend_ ? backend_->device_name() : std::string_view{};
        }
        [[nodiscard]] auto applied_config() const noexcept -> EndpointTunConfig const& { return config_; }
        [[nodiscard]] auto healthy() const noexcept -> bool { return backend_ && backend_->healthy(); }
        [[nodiscard]] auto drained() const noexcept -> bool { return !backend_ || backend_->drained(); }
        [[nodiscard]] auto needs_reconfigure_when_unchanged() const noexcept -> bool { return backend_ && backend_->needs_reconfigure_when_unchanged(); }
        [[nodiscard]] auto active_excludes() const -> std::optional<std::vector<TunCidr>> { return backend_ ? backend_->active_excludes() : std::nullopt; }
        auto close() noexcept -> void { if (backend_) backend_->close(); }
    };

    namespace endpoint_tun_detail {
        using PortOverrideFn = std::expected<EndpointTunPort, std::string>(*)(EndpointTunConfig const&);

        [[nodiscard]] auto open_platform_backend(EndpointTunConfig const& cfg, TunRoutePlan const& plan,
                                               bool* cleanup_drained_out = nullptr)
            -> std::expected<EndpointSystemTunDevice::Backend, std::string>;

        class ScopedTestPortFactory {
            PortOverrideFn prev_ = nullptr;
        public:
            explicit ScopedTestPortFactory(PortOverrideFn fn) noexcept;
            ~ScopedTestPortFactory();
            ScopedTestPortFactory(ScopedTestPortFactory const&) = delete;
            auto operator=(ScopedTestPortFactory const&) -> ScopedTestPortFactory& = delete;
        };
    }
}
