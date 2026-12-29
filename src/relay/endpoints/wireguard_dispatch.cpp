module relay;
import std;
import config;
import relay.module_loader;
import :raw_l3_host;

#ifdef NEXUS_ENABLE_WIREGUARD
namespace relay {
    auto make_wireguard_factory(config::WireGuardEndpoint const& cfg) -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_wireguard_factory)>("wireguard", "nx_wireguard");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(cfg);
    }

    namespace endpoints {
        auto make_wireguard_raw_l3(config::WireGuardEndpoint const& cfg, RawL3Callbacks callbacks)
            -> std::expected<RawL3Session, std::string> {
            static auto const fn = module_entry<decltype(make_wireguard_raw_l3)>("wireguard", "nx_wireguard_raw");
            if (!fn) return std::unexpected(fn.error());
            return (*fn)(cfg, std::move(callbacks));
        }
    }
}
#endif
