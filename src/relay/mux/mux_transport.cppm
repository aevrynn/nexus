module;
#include "../../../include/nexus/protocol_multiplex_transport.h"
module relay:mux_transport;
import std;
import config;
import config.kdl_common;
import net.datagram_frame;
import relay.module_loader;
import relay.plugin;
import relay.plugin_options;
#ifdef MCPP_FEATURE_HTTP2_SESSION_HOST
import relay.http2_session_host;
#endif

namespace relay::mux_transport {
    using Descriptor = nx_multiplex_transport_v1;
    struct Binding {
        Descriptor const* table;
        std::unique_ptr<void, void (*)(void*)> options;
        nx_multiplex_policy limits;

        static auto load(std::string const& library, config::kdl::OptionBlock const& block, std::uint32_t role)
            -> std::expected<Binding, std::string> {
            auto module = relay::plugin_descriptor(library, {}, NX_TRANSPORT);
            if (!module) return std::unexpected(std::move(module.error()));
            auto* table = nx_protocol_multiplex_transport(*module);
            if (!nx_multiplex_transport_valid(table, role) || !(*module)->release)
                return std::unexpected("invalid multiplex transport role");
            plugin::Options options;
            if (auto assigned = options.assign(block); !assigned) return std::unexpected(std::move(assigned.error()));
            nx_multiplex_policy limits{};
            void* state = nullptr;
            if (table->prepare_http2) {
#ifdef MCPP_FEATURE_HTTP2_SESSION_HOST
                state = table->prepare_http2(plugin::host_services(), http2_session_host::services(),
                                             role, options.get(), &limits);
#else
                return std::unexpected("HTTP/2 sessions are unavailable in this build");
#endif
            } else {
                state = table->session->prepare(plugin::host_services(), role, options.get(), &limits);
            }
            auto configured = std::unique_ptr<void, void (*)(void*)>(state, (*module)->release);
            if (!configured || !nx_multiplex_policy_valid(&limits)) {
                auto field = options.error();
                return std::unexpected(field.empty() ? "multiplex transport rejected its options"
                                                     : "invalid multiplex option: " + field);
            }
            return Binding{table, std::move(configured), limits};
        }

        auto framing() const noexcept -> net::DatagramFraming {
            return {(table->framing & NX_SOCKS_ADDRESS) ? net::AddressWire::socks : net::AddressWire::uot,
                    false, (table->framing & NX_TRAILING_CRLF) != 0};
        }
    };

    inline auto target(net::ProxyAddress const& address) noexcept -> nx_destination {
        auto result = nx_destination{.network = NX_TCP,
            .family = static_cast<std::uint8_t>(address.family == net::ProxyAddressFamily::ipv4 ? 4 :
                       address.family == net::ProxyAddressFamily::ipv6 ? 6 : 0),
            .length = address.length, .port = address.port};
        std::copy_n(address.bytes.begin(), result.length, result.host);
        return result;
    }

    struct Inbound {
        std::vector<Binding> transports;

        auto matches(nx_destination const& destination) const noexcept -> bool {
            return std::ranges::any_of(transports, [&destination](Binding const& entry) {
                return entry.table->match(&destination) > 0;
            });
        }

        static auto load(config::InboundMultiplexConfig const& config) -> std::expected<Inbound, std::string> {
            auto libraries = config.library.empty() ? std::vector<std::string>{"module:smux", "module:h2mux"}
                                                    : std::vector<std::string>{config.library};
            Inbound result;
            result.transports.reserve(libraries.size());
            for (auto const& library : libraries) {
                auto bound = Binding::load(library, config.options, NX_INBOUND);
                if (!bound) return std::unexpected(std::move(bound.error()));
                result.transports.push_back(std::move(*bound));
            }
            return result;
        }
    };
}
