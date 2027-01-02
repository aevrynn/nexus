module;
#include "../../../include/nexus/protocol_multiplex_transport.h"
module relay:mux_transport;
import std;
import config;
import net.datagram_frame;
import relay.module_loader;
import relay.plugin;

namespace relay::mux_transport {
    using Descriptor = nx_multiplex_transport_v1;
    struct Binding {
        Descriptor const* table;
        std::unique_ptr<void, void (*)(void*)> options;
        nx_multiplex_policy limits;

        static auto load(std::string const& library, nx_options_v1 const& options, std::uint32_t role)
            -> std::expected<Binding, std::string> {
            auto module = relay::plugin_descriptor(library, {}, NX_TRANSPORT);
            if (!module) return std::unexpected(std::move(module.error()));
            auto* table = nx_protocol_multiplex_transport(*module);
            if (!nx_multiplex_transport_valid(table, role) || !(*module)->release)
                return std::unexpected("invalid multiplex transport role");
            nx_multiplex_policy limits{};
            auto configured = std::unique_ptr<void, void (*)(void*)>(
                table->session->prepare(plugin::host_services(), role, &options, &limits), (*module)->release);
            if (!configured || !nx_multiplex_policy_valid(&limits))
                return std::unexpected("multiplex transport rejected its options");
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

    inline auto bind_defaults(std::string const& library, std::uint32_t role, bool padding, std::uint32_t streams,
                              std::uint32_t sessions = 4, std::uint8_t wire_version = 0) -> std::expected<Binding, std::string> {
        std::array<nx_option_value, 4> values{{
            {.kind = NX_OPTION_BOOL, .file = NX_OPTION_NO_FILE, .boolean = padding},
            {.kind = NX_OPTION_UINT, .file = NX_OPTION_NO_FILE, .u64 = streams},
            {.kind = NX_OPTION_UINT, .file = NX_OPTION_NO_FILE, .u64 = sessions},
            {.kind = NX_OPTION_UINT, .file = NX_OPTION_NO_FILE, .u64 = wire_version},
        }};
        std::array<nx_option_node, 4> nodes{{
            {.name = {"padding", 7}, .arguments = &values[0], .argument_count = 1},
            {.name = {"max-streams", 11}, .arguments = &values[1], .argument_count = 1},
            {.name = {"max-connections", 15}, .arguments = &values[2], .argument_count = 1},
            {.name = {"wire-version", 12}, .arguments = &values[3], .argument_count = 1},
        }};
        nx_options_v1 options{.version = NX_OPTIONS_ABI, .size = sizeof(nx_options_v1),
                              .nodes = nodes.data(), .count = role == NX_INBOUND ? 2u : wire_version ? 4u : 3u};
        return Binding::load(library, options, role);
    }

    struct Inbound {
        Binding transport;
        bool padding;
        std::uint32_t max_streams;

        static auto load(config::InboundMultiplexConfig const& config) -> std::expected<Inbound, std::string> {
            auto bound = bind_defaults("module:smux", NX_INBOUND, config.padding, config.max_streams);
            if (!bound) return std::unexpected(std::move(bound.error()));
            return Inbound{std::move(*bound), config.padding, config.max_streams};
        }
    };

}
