module relay:secure_proxy;
import std;
import platform.wall_clock;
import config;
import httpupgrade;
import tls.profiles;
import :quic_ech;
import :tls_auth_client;
import :tunnel_facade;
import :tcp_proxy_handshake;

namespace relay::tcp_proxy_detail {
    struct SecureProfile {
        tls_dial::Profile tls;
        quic_ech::Profile ech;
        std::unique_ptr<httpupgrade::Profile> transport;
    };
    auto prepare_secure(std::unique_ptr<BasicTcpProxyProfile<SecureProfile>>, config::TcpProxyOutbound const&,
                        std::unique_ptr<httpupgrade::Profile>, bool dns_available, std::shared_ptr<platform::WallClock> const&)
        -> std::expected<TunnelFactory, std::string>;
    auto secure_factory(std::unique_ptr<BasicTcpProxyProfile<SecureProfile>> profile) -> TunnelFactory;
}
