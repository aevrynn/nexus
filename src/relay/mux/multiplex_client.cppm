module relay:multiplex_client;
import std;
import config;
import relay.plugin;
import :types;
import :tunnel_facade;
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
import :secure_proxy;
import :tcp_proxy_handshake;
#endif

namespace relay {
    [[nodiscard]] auto make_multiplex_transport(TunnelFactory&&, config::MultiplexConfig const&, std::string const&)
        -> std::expected<TunnelFactory, std::string>;
    [[nodiscard]] auto make_multiplex_tcp(plugin::Handle, std::string_view host, std::uint16_t port,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms, TcpSocketOptions options, bool fast_open, bool udp)
        -> std::expected<TunnelFactory, std::string>;
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
    [[nodiscard]] auto make_multiplex_tls(
        std::unique_ptr<tcp_proxy_detail::BasicTcpProxyProfile<tcp_proxy_detail::SecureProfile>>,
        HttpTunnelTransport const*) -> std::expected<TunnelFactory, std::string>;
#endif
}
