module cli.http3_listener_ip;
import std;
import config;
import relay.http3_datagrams.network;

namespace cli::quic_application {
    auto make_ip_server_port(std::string const&, std::uint16_t) ->
        std::expected<relay::http3_datagrams::Device, std::string> {
        return std::unexpected("MASQUE CONNECT-IP server is unavailable in this build");
    }

    auto make_system_endpoint_ip_server_port(config::Http3ServerEndpoint const&) ->
        std::expected<relay::http3_datagrams::Device, std::string> {
        return std::unexpected("MASQUE system TUN server is unavailable in this build");
    }
}
