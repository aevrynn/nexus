// Outbound generic sing-mux / smux pool decorator wrapping any stream TunnelFactory.
module relay;
import std;
import config;
import mux.smux_wire;
import mux.sing_wire;
import mux.smux_streams;
import mux.smux_session;
import :mux_outbound_pool;

namespace relay {
    namespace {
        struct SmuxTraits {
            using Proto = mux::smux::Session<mux_pool_detail::PaddedLower>;
            using Stream = mux::smux::Stream<Proto>;
            using StreamId = std::uint32_t;
            static constexpr std::uint8_t proto_id = mux::sing::proto_smux;
            static constexpr std::string_view label = "mux";

            static auto make_proto(mux_pool_detail::PaddedLower& lower, config::MultiplexConfig const& cfg) -> Proto {
                return Proto(lower, true, mux::smux::version_2, mux::smux::Limits{.max_streams = cfg.max_streams});
            }
            static auto can_open_more(mux_pool_detail::Carrier<SmuxTraits> const& c) noexcept -> bool {
                return c.usable();
            }
        };
    }

    auto make_h2mux_factory(TunnelFactory inner, config::MultiplexConfig cfg)
        -> std::expected<TunnelFactory, std::string>;

    auto make_mux_factory(TunnelFactory inner, config::MultiplexConfig cfg)
        -> std::expected<TunnelFactory, std::string> {
        if (!cfg.enabled) return inner;
        if (cfg.max_connections == 0 ||
            (cfg.max_streams > 0 && cfg.min_streams > cfg.max_streams))
            return std::unexpected("invalid multiplex pool limits");
        if (cfg.protocol == config::MultiplexProtocol::h2mux) {
#ifdef NEXUS_ENABLE_H2MUX
            return make_h2mux_factory(std::move(inner), cfg);
#else
            return std::unexpected("h2mux multiplex requires http2 support in this build");
#endif
        }
        return mux_pool_detail::make_pool_factory<SmuxTraits>(std::move(inner), cfg);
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
