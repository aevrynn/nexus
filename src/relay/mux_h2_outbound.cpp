// Outbound h2mux (HTTP/2 multiplex over nghttp2) pool decorator wrapping any stream TunnelFactory.
module relay;
import std;
import config;
import mux.sing_wire;
import mux.h2mux_session;
import :mux_outbound_pool;

namespace relay {
    namespace {
        struct H2MuxTraits {
            using Proto = mux::h2mux::Session<mux_pool_detail::PaddedLower>;
            static constexpr std::uint8_t proto_id = mux::sing::proto_h2mux;
            static constexpr std::string_view label = "h2mux";

            static auto make_proto(mux_pool_detail::PaddedLower& lower, config::MultiplexConfig const& cfg) -> Proto {
                return Proto(lower, true, mux::h2mux::Limits{.max_streams = cfg.max_streams});
            }
        };
    }

    auto make_h2mux_factory(TunnelFactory inner, config::MultiplexConfig cfg)
        -> std::expected<TunnelFactory, std::string> {
        return mux_pool_detail::make_pool_factory<H2MuxTraits>(std::move(inner), cfg);
    }
}
