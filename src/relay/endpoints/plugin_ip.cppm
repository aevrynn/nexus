// Host transport policy and immutable configuration for the public IP role.
module;
#include "../../../include/nexus/protocol_endpoint.h"
module relay:plugin_ip;
import std;
import platform.socket_options;
import relay.plugin;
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

    // Only shared identities need pre-dial status and coordinated source
    // ports. Workers hold the same identity through their last callback.
    struct IpIdentity {
        plugin::Handle profile;
        nx_endpoint_control_v1 const& api;
        std::string name;
        std::stop_source failure;
        L3PortPool ports;
        std::mutex mutex;
        MeshNetwork last{};
        bool online = false;

        IpIdentity(plugin::Handle owner, nx_endpoint_control_v1 const& control, std::string const& tag)
            : profile(std::move(owner)), api(control), name(tag) {}
    };

    struct IpPort {
        IpBinding binding;
        std::uint64_t dns_generation;
        std::uint32_t flags;
        nx_ip_port_v1 const& port;
        std::unique_ptr<void, void (*)(void*)> object;
        std::span<nx_destination const> peers;
        std::optional<std::array<std::uint8_t, 32>> certificate;
        std::shared_ptr<IpIdentity> identity;
        [[nodiscard]] auto system() const noexcept -> bool { return flags & NX_IP_SYSTEM; }
        [[nodiscard]] auto configuration() const noexcept -> void* {
            return identity ? identity->profile->configuration : object.get();
        }
    };

    namespace endpoints {
        auto make_ip_factory(IpPortHandle, EndpointMonitor&) -> std::expected<TunnelFactory, std::string>;
    }
}
