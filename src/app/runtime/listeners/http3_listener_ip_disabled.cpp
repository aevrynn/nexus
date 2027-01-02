module cli.http3_listener_ip;
import std;
import relay.http3_datagrams.network;

namespace cli::quic_application {
    auto make_ip_server_port(std::string const&, std::uint16_t) ->
        std::expected<relay::http3_datagrams::Device, std::string> {
        return std::unexpected("HTTP/3 system packet device is unavailable on this platform");
    }

}
