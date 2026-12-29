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
                             OpenVpnServerCallbacks callbacks) -> std::expected<OpenVpnServer, std::string> {
        auto loaded = ovpn_srv_detail::load_server_shared_config(cfg, callbacks.issue_auth_token);
        if (!loaded) return std::unexpected(loaded.error());
        using Host = OpenVpnServerHost;
        static constexpr OpenVpnServerOps ops{
            [](void* p, std::span<OpenVpnPacket const> batch) { static_cast<Host*>(p)->submit_tun(batch); },
            [](void* p) { return static_cast<Host*>(p)->start(); },
            [](void* p, bool admit) noexcept { static_cast<Host*>(p)->set_admitting(admit); },
            [](void* p) noexcept { static_cast<Host*>(p)->stop(); },
            [](void* p) noexcept { return static_cast<Host*>(p)->running(); },
            [](void* p) noexcept { return static_cast<Host*>(p)->quiesced(); },
            [](void* p) { return static_cast<Host*>(p)->stats(); },
        };
        return OpenVpnServer{std::make_shared<Host>(context, std::move(loaded->first),
            std::move(callbacks), std::move(loaded->second)), &ops};
    }
}
