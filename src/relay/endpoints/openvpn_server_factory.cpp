module relay.endpoints.openvpn_server;
import std;
import config.endpoint_types;
import corosio;
import relay.endpoints.openvpn_server_impl;
import relay.endpoints.openvpn_server_pool;

namespace relay::endpoints {
#ifdef NEXUS_PROTOCOL_MODULES
#define make_openvpn_server nx_openvpn_server
#endif
    auto make_openvpn_server(config::OpenVpnServerEndpoint const& cfg, corosio::io_context& context,
                             OpenVpnServerCallbacks callbacks) -> std::expected<std::shared_ptr<OpenVpnServer>, std::string> {
        auto loaded = ovpn_srv_detail::load_server_shared_config(cfg, callbacks.issue_auth_token);
        if (!loaded) return std::unexpected(loaded.error());
        return std::make_shared<OpenVpnServerHost>(context, std::move(loaded->first), std::move(callbacks), std::move(loaded->second));
    }
}
