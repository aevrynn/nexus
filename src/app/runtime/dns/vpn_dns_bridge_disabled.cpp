// Disabled VPN DNS bridge stub used when neither openvpn nor openconnect feature is enabled.
module cli.vpn_dns_bridge;
import std;
import config;

namespace cli {
    auto ensure_vpn_dns_bridge_registered() noexcept -> void {}
    auto install_vpn_dns_bridge() -> void {}
    auto retire_vpn_dns_generation(std::uint64_t) noexcept -> void {}
    auto swap_vpn_dns_config_generation(std::uint64_t) noexcept -> std::uint64_t { return 0; }
    auto swap_vpn_dns_executor(void const*) noexcept -> void const* { return nullptr; }
    auto vpn_dns_bridge_available() noexcept -> bool { return false; }
}
