// Outbound multiplex pool decorator for a stream tunnel.
module relay;
import std;
import config;
#ifdef MCPP_FEATURE_MULTIPLEX_CLIENT
import :multiplex_client;
#endif

namespace relay {
    auto make_mux_factory(TunnelFactory&& inner, config::MultiplexConfig cfg)
        -> std::expected<TunnelFactory, std::string> {
        if (!cfg.enabled) return std::move(inner);
        if (cfg.max_connections == 0 ||
            (cfg.max_streams > 0 && cfg.min_streams > cfg.max_streams))
            return std::unexpected("invalid multiplex pool limits");
#ifdef MCPP_FEATURE_MULTIPLEX_CLIENT
        return make_multiplex_transport(std::move(inner), cfg);
#else
        return std::unexpected("multiplex transport is unavailable in this build");
#endif
    }

    auto Server::wrap_outbound_multiplex(std::size_t outbound_index, config::MultiplexConfig const& cfg)
        -> std::expected<void, std::string> {
        if (!cfg.enabled) return {};
        if (!can_mutate_outbounds())
            return std::unexpected("stop the server before wrapping outbound multiplex");
        if (outbound_index < 2 || outbound_index - 2 >= outbounds.size())
            return std::unexpected("invalid outbound index for multiplex");
        auto wrapped = make_mux_factory(std::move(outbounds[outbound_index - 2]), cfg);
        if (!wrapped) return std::unexpected(std::move(wrapped.error()));
        outbounds[outbound_index - 2] = std::move(*wrapped);
        return {};
    }
}
