// Distribution-only native adapters use the exact same module graph as their
// host. No C++ objects cross the public third-party protocol ABI.
module;
#include <dlfcn.h>
module relay;
import std;
import config;
import :raw_l3_host;

namespace relay {
    namespace {
        // Factory closures and worker-local pools may outlive the configuration.
        // Keep each module resident until process exit, including during reload.
        template<class Fn>
        auto module_entry(char const* name, char const* symbol) -> std::expected<Fn*, std::string> {
            std::error_code ec;
            auto exe = std::filesystem::read_symlink("/proc/self/exe", ec);
            if (ec || !exe.is_absolute()) return std::unexpected("cannot locate executable for protocol module");
            auto dir = exe.parent_path();
            if (dir == "/usr/bin") dir = "/usr/lib/nexus";
            auto file = dir / (std::string(
#ifdef NEXUS_DISTRIBUTION_CLIENT
                "nxp-"
#else
                "nxd-"
#endif
            ) + name + ".so");
            auto handle = dlopen(file.c_str(), RTLD_NOW | RTLD_LOCAL);
            if (!handle) {
                auto reason = dlerror();
                return std::unexpected(reason ? reason : "cannot load protocol module");
            }
            auto entry = reinterpret_cast<Fn*>(dlsym(handle, symbol));
            if (!entry) {
                dlclose(handle);
                return std::unexpected("incompatible protocol module " + file.string());
            }
            return entry;
        }
    }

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
