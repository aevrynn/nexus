// Host transport policy and immutable configuration for the public IP role.
module;
#include "../../../include/nexus/protocol_ip.h"
module relay:plugin_ip;
import std;
import platform.socket_options;
import relay.endpoints.vpn_dns_registry;
#ifdef MCPP_FEATURE_TLS_DIAL
import tls.profiles;
#endif
import :types;
import :tunnel_facade;
import :server_interface;

namespace relay {
    struct IpBinding {
        platform::TcpSocketOptions options;
        std::optional<std::size_t> bootstrap;
        std::uint32_t timeout_ms = 10000;
        bool detour = false;
        std::string dns_tag;
        endpoints::VpnDnsKind dns_kind = endpoints::VpnDnsKind::plugin;
#ifdef MCPP_FEATURE_TLS_DIAL
        std::shared_ptr<tls::ShapedClientProfile const> tls_profile;
#endif
        std::shared_ptr<nx_tls_memory_v1 const> memory_tls;
        std::uint16_t mtu = 0;
        bool monitor = false;
    };

    struct IpPort {
        IpBinding binding;
        std::uint64_t dns_generation;
        std::uint32_t flags;
        nx_ip_port_v1 const& port;
        std::unique_ptr<void, void (*)(void*)> object;
        std::span<nx_destination const> peers;
        std::optional<std::array<std::uint8_t, 32>> certificate;
        [[nodiscard]] auto system() const noexcept -> bool { return flags & NX_IP_SYSTEM; }
    };

    namespace endpoints {
        auto make_ip_factory(IpPortHandle, EndpointMonitor&) -> std::expected<TunnelFactory, std::string>;
    }
}
