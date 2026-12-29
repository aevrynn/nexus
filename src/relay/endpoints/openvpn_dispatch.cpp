module relay.endpoints.openvpn_server;
import std;
import config.endpoint_types;
import corosio;
import relay.module_loader;

namespace relay::endpoints {
    auto make_openvpn_server(config::OpenVpnServerEndpoint const& cfg, corosio::io_context& context,
                             OpenVpnServerCallbacks callbacks) -> std::expected<std::shared_ptr<OpenVpnServer>, std::string> {
#ifdef NEXUS_DISTRIBUTION_CLIENT
        (void)cfg; (void)context; (void)callbacks;
        return std::unexpected("OpenVPN server unavailable in client-only build");
#else
        static auto const fn = module_entry<decltype(make_openvpn_server)>("openvpn", "nx_openvpn_server");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(cfg, context, std::move(callbacks));
#endif
    }
}
