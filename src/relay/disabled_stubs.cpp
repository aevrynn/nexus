module relay;
import std;
import platform.wall_clock;
import config;
import relay.plugin;
import corosio;
import http.channel.config;

namespace relay {

#ifndef MCPP_FEATURE_STREAM_ADMISSION
    auto validate_admission(config::StreamInbound const&, config::PluginSpec const&, unsigned,
                            plugin::ListenerResources&) -> std::expected<plugin::Handle, std::string> {
        return std::unexpected("stream listener is unavailable in this build");
    }
#endif

#ifndef NEXUS_HTTP_SERVER
    auto validate_http_stream(config::HttpInbound const&) -> std::expected<void, std::string> {
        return std::unexpected("HTTP stream inbound is unavailable in this build");
    }
    auto Server::prepare_http_modern_inbound(config::HttpInbound const&) -> std::expected<void, std::string> {
        return std::unexpected("HTTP TLS inbound is unavailable in this build");
    }
#endif


#ifndef MCPP_FEATURE_PLUGIN_IP
    auto prepare_ip_port(config::NamedEndpoint const&, bool, plugin::EndpointProfiles*, std::shared_ptr<platform::WallClock> const&)
        -> std::expected<IpPortHandle, std::string> {
        return std::unexpected("IP ports are unavailable in this build");
    }
    namespace endpoints {
        auto make_ip_raw(IpPortHandle, RawL3Callbacks) -> std::expected<RawL3Session, std::string> {
            return std::unexpected("system TUN IP ports are unavailable in this build");
        }
    }
#endif
}
