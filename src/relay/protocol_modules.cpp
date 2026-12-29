// Distribution-only native adapters use the exact same module graph as their
// host. No C++ objects cross the public third-party protocol ABI.
module relay;
import std;
import config;
import relay.module_loader;
import :raw_l3_host;

namespace relay {

    auto make_snell_v4_factory(config::SnellOutbound const& cfg) -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_snell_v4_factory)>("snell", "nx_snell_v4");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(cfg);
    }
    auto make_snell_v5_factory(config::SnellInbound const& cfg, std::shared_ptr<SnellReplayRegistry> registry)
        -> std::expected<InboundFactory, std::string> {
        static auto const fn = module_entry<decltype(make_snell_v5_factory)>("snell", "nx_snell_v5");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(cfg, std::move(registry));
    }
    auto make_openvpn_factory(config::OpenVpnClientEndpoint const& cfg) -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_openvpn_factory)>("openvpn", "nx_openvpn");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(cfg);
    }
    auto make_openconnect_factory(config::OpenConnectEndpoint const& cfg) -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_openconnect_factory)>("openconnect", "nx_openconnect");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(cfg);
    }
    namespace endpoints {
        auto make_openvpn_raw_l3(config::OpenVpnClientEndpoint const& cfg, std::uint64_t generation,
                                     RawL3Callbacks callbacks) -> std::expected<RawL3Session, std::string> {
            static auto const fn = module_entry<decltype(make_openvpn_raw_l3)>("openvpn", "nx_openvpn_raw");
            if (!fn) return std::unexpected(fn.error());
            return (*fn)(cfg, generation, std::move(callbacks));
        }
        auto make_openconnect_raw_l3(config::OpenConnectEndpoint const& cfg, std::uint64_t generation,
                                     RawL3Callbacks callbacks) -> std::expected<RawL3Session, std::string> {
            static auto const fn = module_entry<decltype(make_openconnect_raw_l3)>("openconnect", "nx_openconnect_raw");
            if (!fn) return std::unexpected(fn.error());
            return (*fn)(cfg, generation, std::move(callbacks));
        }
    }
}
