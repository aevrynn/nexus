// Preparation and live registration share a single carrier factory.
// Its constructors never open a listener, dial or start a worker.
module relay;
import :tcp_proxy_impl;
import std;
import config;
import relay.plugin;

namespace relay {
    auto make_mux_factory(TunnelFactory&&, config::MultiplexConfig) -> std::expected<TunnelFactory, std::string>;

    auto validate_tcp_proxy(config::TcpProxyOutbound const& config, bool dns_available,
                            plugin::ConfigurationBatch& batch) -> std::expected<void, std::string> {
        auto prepared = tcp_proxy_detail::make_tcp_proxy_factory(config, dns_available, &batch);
        if (!prepared) return std::unexpected(std::move(prepared.error()));
        if (config.multiplex && config.multiplex->enabled) {
            auto wrapped = make_mux_factory(std::move(*prepared), *config.multiplex);
            if (!wrapped) return std::unexpected(std::move(wrapped.error()));
        }
        return {};
    }

    auto Server::add_tcp_proxy(config::TcpProxyOutbound const& config, plugin::ConfigurationBatch* batch)
        -> std::expected<std::size_t, std::string> {
        if (!can_mutate_outbounds()) return std::unexpected("stop the server before changing the outbound");
        auto resolver = config.bootstrap_index;
        if (resolver && (!dns_routing || *resolver >= dns_routing->resolver_count()))
            return std::unexpected("invalid TCP proxy bootstrap resolver");
        auto factory = tcp_proxy_detail::make_tcp_proxy_factory(config, dns_routing.has_value(), batch, wall_clock);
        if (!factory) return std::unexpected(std::move(factory.error()));
        auto index = outbounds.size() + 2;
        outbounds.push_back(std::move(*factory));
        if (resolver && (!max_bootstrap_index || *resolver > *max_bootstrap_index)) max_bootstrap_index = resolver;
        return index;
    }
}
