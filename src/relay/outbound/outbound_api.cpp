module relay;
import std;
import config;
import corosio;
import relay.plugin;
import http.channel.config;
import proxy.v5;
#ifdef MCPP_FEATURE_PLUGIN_IP
import :plugin_ip;
#endif

namespace relay {
    auto Server::skip_outbound() -> void {
        if (!can_mutate_outbounds()) return;
        outbounds.emplace_back();
        outbounds.back().create = [](Session&, io::io_context&, bool, TcpSocketOptions const*) -> pro::proxy<TunnelFacade> {
            return {};
        };
    }

    namespace {
        template<class DnsRoutingOpt, class Make>
        auto register_outbound(std::vector<TunnelFactory>& outbounds, DnsRoutingOpt const& dns_routing,
                               std::optional<std::size_t>& max_bootstrap_index,
                               std::optional<std::size_t> bootstrap, Make&& make)
            -> std::expected<std::size_t, std::string> {
            if (bootstrap && (!dns_routing || *bootstrap >= dns_routing->resolver_count()))
                return std::unexpected("invalid bootstrap resolver");
            auto factory = make();
            if (!factory) return std::unexpected(std::move(factory.error()));
            auto index = outbounds.size() + 2;
            outbounds.push_back(std::move(*factory));
            if (bootstrap && (!max_bootstrap_index || *bootstrap > *max_bootstrap_index))
                max_bootstrap_index = bootstrap;
            return index;
        }
    }


    auto Server::prepare_admission(config::PluginSpec const& spec,
        config::StreamInbound const& cfg, TrafficProtocol tcp, TrafficProtocol udp, plugin::ListenerResources* shared)
        -> std::expected<void, std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before changing authentication");
#ifdef MCPP_FEATURE_STREAM_ADMISSION
        auto resolver = cfg.authentication ? cfg.authentication->fallback_resolver_index : std::nullopt;
        if (resolver && (!dns_routing || *resolver >= dns_routing->resolver_count()))
            return std::unexpected("invalid TLS authentication fallback resolver");
        auto policy = plugin::load_admission(spec, cfg, shared, wall_clock);
        if (!policy) return std::unexpected(std::move(policy.error()));
#ifdef MCPP_FEATURE_HTTP_CHANNEL
        if (cfg.http_channel && cfg.http_channel->endpoint.version == http::channel::HttpVersion::http3) {
            if (cfg.authentication) return std::unexpected("HTTP/3 channels require ordinary TLS and a stream plugin");
            auto listener = make_http_channel_h3(*this, std::move(policy->filter), cfg, inbound_tls_runtime, tcp, udp);
            if (!listener) return std::unexpected(std::move(listener.error()));
            http3_channel_inbound = std::move(*listener);
            split_listener = true;
            stream_admission = {};
            return {};
        }
#else
        if (cfg.http_channel) return std::unexpected("HTTP channels are not available in this build");
#endif
        auto prepared = make_admission_factory(std::move(*policy), cfg, inbound_tls_runtime, tcp, udp);
        if (!prepared) return std::unexpected(std::move(prepared.error()));
#ifdef MCPP_FEATURE_HTTP_CHANNEL
        http3_channel_inbound.reset();
        split_listener = cfg.http_channel.has_value();
#endif
        if (resolver && (!max_bootstrap_index || *resolver > *max_bootstrap_index)) max_bootstrap_index = resolver;
        stream_admission = std::move(*prepared);
        return {};
#else
        return std::unexpected("TLS stream admission is unavailable in this build");
#endif
    }

    auto Server::add_quic_application(config::QuicAppOutbound const& cfg) -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_QUIC_APPLICATION_OUTBOUND
        return register_outbound(outbounds, dns_routing, max_bootstrap_index, cfg.bootstrap_index, [&] {
            return make_quic_application_factory(cfg, dns_routing.has_value(), wall_clock);
        });
#else
        (void)cfg;
        return std::unexpected("QUIC application transport is unavailable in this build");
#endif
    }

    auto Server::add_quic_tunnel(config::Http3TunnelPlan const& plan, config::EndpointL3Options const* endpoint)
        -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef NEXUS_ENABLE_MASQUE_OUTBOUND
        return register_outbound(outbounds, dns_routing, max_bootstrap_index, plan.bootstrap_index, [&] {
            return make_quic_tunnel_factory(plan, endpoint, dns_routing.has_value(), wall_clock);
        });
#else
        (void)plan;
        (void)endpoint;
        return std::unexpected("HTTP/3 datagram transport is unavailable in this build");
#endif
    }

    auto Server::add_ip_port(IpPortHandle port) -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
#ifdef MCPP_FEATURE_PLUGIN_IP
        if (!port || port->system()) return std::unexpected("invalid userspace IP port");
        EndpointMonitor monitor;
        auto result = register_outbound(outbounds, dns_routing, max_bootstrap_index, port->binding.bootstrap,
                                        [&] { return endpoints::make_ip_factory(std::move(port), monitor); });
        if (result && monitor.snapshot) endpoint_monitors.push_back(std::move(monitor));
        return result;
#else
        (void)port;
        return std::unexpected("IP ports are unavailable in this build");
#endif
    }
}
