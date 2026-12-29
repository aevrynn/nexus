module relay;
import std;
import config;
import relay.module_loader;

#ifdef NEXUS_ENABLE_TOR
namespace relay {
    auto make_tor_factory(config::TorServiceConfig const& cfg, std::uint32_t timeout_ms)
        -> std::expected<TunnelFactory, std::string> {
        static auto const fn = module_entry<decltype(make_tor_factory)>("tor", "nx_tor");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(cfg, timeout_ms);
    }
}
#endif
