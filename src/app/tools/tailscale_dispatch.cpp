module cli.tailscale_endpoint;
import std;
import relay;
import relay.module_loader;

#ifdef MCPP_FEATURE_TAILSCALE_ENDPOINT
namespace cli::tailscale_endpoint {
    // Resolve once per factory, before the endpoint registers a generation or
    // opens an identity. All exit views still share a single userspace link.
    auto make_userspace(Config config, ExitLinks* exits) -> std::expected<relay::MeshLink, std::string> {
        static auto const fn = relay::module_entry<decltype(make_userspace), "tailscale">("nx_tailscale");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(std::move(config), exits);
    }

    auto make_system_service(Config config) -> std::expected<SystemService, std::string> {
        static auto const fn = relay::module_entry<decltype(make_system_service), "tailscale">("nx_tailscale_system");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(std::move(config));
    }
}
#endif
