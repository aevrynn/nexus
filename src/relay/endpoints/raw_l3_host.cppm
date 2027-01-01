// Raw L3 System TUN callback & session partition exported by relay.
module;
#include <proxy/proxy_macros.h>

export module relay:raw_l3_host;
import std;
import config;
import functional;
import net.udp_socket;
import platform.network_state;
import proxy.v5;
import :server_interface;

export namespace relay::endpoints {
    // Protocol observations only. Interface naming, bypass routes and route
    // installation belong to the system TUN host.
    struct RawRouteHints {
        std::vector<std::string> include, exclude;
        bool default_v4 = false, default_v6 = false;
        auto operator==(RawRouteHints const&) const -> bool = default;
    };

    struct RawIpNetworkSpec {
        std::uint16_t mtu = 1400;
        std::vector<std::string> addresses;
        RawRouteHints routes;
        std::vector<net::UdpEndpoint> outer_peers;
        std::uint64_t revision = 0;
        auto operator==(RawIpNetworkSpec const&) const -> bool = default;
    };

    enum class RawDelivery { accepted, blocked, failed };
    enum class RawAdmission { accepted, accepted_full, unavailable };
    struct RawL3Callbacks {
        functional::copyable_function<RawDelivery(std::span<std::uint8_t const>)> on_rx_ip;
        functional::copyable_function<bool(RawIpNetworkSpec const&)> on_network_update;
        functional::copyable_function<void(bool healthy, std::string_view detail)> on_health;
        functional::copyable_function<void()> on_writable;
    };

    PRO_DEF_MEM_DISPATCH(RawL3Start, start);
    PRO_DEF_MEM_DISPATCH(RawL3SendIp, send_ip);
    PRO_DEF_MEM_DISPATCH(RawL3Reconnect, reconnect);
    PRO_DEF_MEM_DISPATCH(RawL3NetworkChange, network_change);
    PRO_DEF_MEM_DISPATCH(RawL3Stop, stop);
    PRO_DEF_MEM_DISPATCH(RawL3Drained, drained);
    PRO_DEF_MEM_DISPATCH(RawL3Healthy, healthy);
    PRO_DEF_MEM_DISPATCH(RawL3Failure, failure);
    struct RawL3SessionFacade : pro::facade_builder
        ::add_convention<RawL3Start, std::expected<void, std::string>(std::shared_ptr<relay::Server>, std::optional<std::size_t>)>
        ::add_convention<RawL3SendIp, RawAdmission(std::span<std::uint8_t const>)>
        ::add_convention<RawL3Reconnect, void() noexcept>
        ::add_convention<RawL3NetworkChange, void(platform::network::Change const&) noexcept>
        ::add_convention<RawL3Stop, void() noexcept>
        ::add_convention<RawL3Drained, bool() const noexcept>
        ::add_convention<RawL3Healthy, bool() const noexcept>
        ::add_convention<RawL3Failure, std::optional<std::string>() const>
        ::build {};
    using RawL3Session = pro::proxy<RawL3SessionFacade>;

    [[nodiscard]] auto make_ip_raw(IpPortHandle, RawL3Callbacks)
        -> std::expected<RawL3Session, std::string>;
}
