#pragma once

namespace {
    auto test_170e_fail_closed_services() -> void {
        logging::Runtime logs;
        cli::OptionalServicesRuntime rt;
        // Invalid service configurations still fail closed cleanly without leaking handles.
        auto check_fail = [&](config::ServicesConfig const& c, std::string_view tag) {
            auto r = rt.start(c, logs);
            require(!r.has_value() && rt.active_count() == 0, tag);
        };
        { config::ServicesConfig c; c.acme = config::AcmeServiceConfig{}; check_fail(c, "acme invalid config"); }
        { config::ServicesConfig c; c.sni_demux = config::SniDemuxConfig{.listen_host = "not-an-ip", .listen_port = 0}; check_fail(c, "sni-demux invalid host"); }
        { config::ServicesConfig c; c.reverse_tunnel = config::ReverseTunnelServiceConfig{}; check_fail(c, "reverse-tunnel empty token"); }
        { config::ServicesConfig c; c.bridge = config::BridgeServiceConfig{.physical_interface = "nx_no_if99"}; check_fail(c, "bridge missing iface"); }
        {
            config::TcpProxyOutbound remote{
                .protocol = config::TcpProxyProtocol::plugin,
                .plugin = config::PluginSpec{.library = "module:tor"},
                .host = "198.51.100.1", .port = 9050,
            };
            relay::plugin::ConfigurationBatch batch;
            auto result = relay::validate_tcp_proxy(remote, false, batch);
            require(!result && result.error().contains("allow-remote-socks") && rt.active_count() == 0,
                    "Tor remote SOCKS rejected by default");
        }
        {
            config::ServicesConfig c;
            auto options = config::PluginSpec::parse_options(R"(derp-server listen-host="not-an-ip")");
            require(options.has_value(), "DERP options syntax");
            c.plugins.push_back({"derp-server", {.library = "module:derp", .structured_options = std::move(*options)}});
            check_fail(c, "derp-server invalid host");
        }
    }
}
