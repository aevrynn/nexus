module config;
import std;
import config.kdl_common;
import glaze;

namespace config {
    using kdl::Node;
    auto parse_tcp_proxy_outbound(Node&, TcpProxyProtocol, TcpProxyOutbound&) -> std::expected<void, std::string>;
    auto parse_tcp_dial_option(Node const&, TcpSocketOptions&) -> std::expected<bool, std::string>;
    auto inbound(Node&, InboundConfig&) -> std::expected<std::uint16_t, std::string>;

    namespace {
        // Native spelling selects the same role as an explicit plugin. Only
        // collect common carrier fields here. Preserve order, tags and all
        // nested protocol options for the module's configuration factory.
        [[nodiscard]] auto stream_carrier(Node& node, TcpProxyOutbound* outbound)
            -> std::expected<Node, std::string> {
            if (node.tag || node.properties.size() != 1) return kdl::error("invalid Snell instance");
            Node carrier{.name = node.name, .arguments = node.arguments};
            carrier.properties.push_back({"type", {std::string("plugin"), {}}});
            carrier.children.push_back(Node{.name = "library", .arguments = {{std::string("builtin:snell"), {}}}});
            Node options{.name = "options"};
            for (auto& child : node.children) {
                auto const& key = child.name;
                if (!outbound) {
                    if (key == "listen") carrier.children.push_back(std::move(child));
                    else options.children.push_back(std::move(child));
                } else if (key == "server" || key == "connect-timeout-ms" || key == "detour" ||
                           key == "domain-resolver" || key == "tcp-fast-open" || key == "multiplex" ||
                           key == "tls" || key == "transport" || key == "udp") {
                    carrier.children.push_back(std::move(child));
                } else {
                    auto dial = parse_tcp_dial_option(child, outbound->tcp_options);
                    if (!dial) return std::unexpected(std::move(dial.error()));
                    if (!*dial) options.children.push_back(std::move(child));
                }
            }
            if (options.children.empty()) return kdl::error("missing Snell options");
            carrier.children.push_back(std::move(options));
            return carrier;
        }
    }

    [[gnu::cold, clang::minsize]] auto parse_snell_outbound(Node& node, TcpProxyOutbound& result)
        -> std::expected<void, std::string> {
        auto carrier = stream_carrier(node, &result);
        if (!carrier) return std::unexpected(std::move(carrier.error()));
        result.udp = true;
        auto parsed = parse_tcp_proxy_outbound(*carrier, TcpProxyProtocol::plugin, result);
        if (!parsed) return parsed;
        if (result.detour && result.tcp_options.tcp_fast_open)
            return kdl::error("tcp-fast-open belongs to the physical outbound");
        return {};
    }

    [[gnu::cold, clang::minsize]] auto parse_snell_inbound(Node& node, InboundConfig& result)
        -> std::expected<std::uint16_t, std::string> {
        auto carrier = stream_carrier(node, nullptr);
        if (!carrier) return std::unexpected(std::move(carrier.error()));
        return inbound(*carrier, result);
    }
}
