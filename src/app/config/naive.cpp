module config;
import std;
import config.kdl_common;
import glaze;

namespace config {
    using kdl::Node;
    auto parse_tcp_proxy_outbound(Node&, TcpProxyProtocol, TcpProxyOutbound&) -> std::expected<void, std::string>;
    auto valid_http_login(std::string_view) noexcept -> bool;

    namespace {
        // Translate native transport spelling once. The HTTP parsers handle
        // listening, dialing, TLS and pool settings. Keep module options in
        // order and let the role factory check their schema at binding.
        [[nodiscard]] auto http_carrier(Node& input, bool server) -> std::expected<Node, std::string> {
            Node carrier{.name = input.name, .arguments = input.arguments};
            carrier.properties.push_back({"type", {std::string("plugin"), {}}});
            carrier.children.reserve(input.children.size() + 3);
            Node options{.name = "options"};
            std::string_view version = "h2";
            bool selected = false;
            for (auto& field : input.children) {
                if (field.name == "protocol") {
                    auto value = kdl::scalar(field);
                    if (std::exchange(selected, true) || !value ||
                        (*value != "h2" && *value != "h3" && !(server && *value == "both")))
                        return kdl::error("invalid or duplicate NaiveProxy protocol");
                    version = *value;
                } else if (server && field.name == "authentication" && field.children.empty()) {
                    return kdl::error("NaiveProxy inbound requires named HTTP users");
                } else if (field.name == "padding" || field.name == "fallback-status" ||
                           field.name == "extra-header" || field.name == "stream-receive-window" ||
                           field.name == "connection-receive-window") {
                    options.children.push_back(std::move(field));
                } else if (PluginSpec::is_field(field.name) || field.name == "http-version" ||
                           field.name == "http2" || field.name == "http3" || field.name == "connect-udp" ||
                           field.name == "udp" || field.name == "transport" || field.name == "udp-advertise-ip") {
                    return kdl::error("unsupported NaiveProxy field: ", field.name);
                } else {
                    carrier.children.push_back(std::move(field));
                }
            }
            if (server) {
                carrier.children.push_back(Node{.name = "http2", .arguments = {{version != "h3", {}}}});
                carrier.children.push_back(Node{.name = "http3", .arguments = {{version != "h2", {}}}});
            } else {
                carrier.children.push_back(Node{.name = "http-version", .arguments = {{std::string(version), {}}}});
            }
            carrier.children.push_back(Node{.name = "library", .arguments = {{std::string("builtin:naive"), {}}}});
            if (!options.children.empty()) carrier.children.push_back(std::move(options));
            return carrier;
        }
    }

    [[gnu::cold, clang::minsize]] auto parse_naive_outbound(Node& node, TcpProxyOutbound& result)
        -> std::expected<void, std::string> {
        auto carrier = http_carrier(node, false);
        if (!carrier) return std::unexpected(std::move(carrier.error()));
        if (auto parsed = parse_tcp_proxy_outbound(*carrier, TcpProxyProtocol::plugin, result); !parsed)
            return parsed;
        if (!valid_http_login(result.username)) return kdl::error("NaiveProxy requires HTTP authentication");
        return {};
    }

    [[gnu::cold, clang::minsize]] auto translate_naive_inbound(Node& node) -> std::expected<Node, std::string> {
        if (node.tag || node.properties.size() != 1) return kdl::error("invalid NaiveProxy inbound");
        return http_carrier(node, true);
    }
}
