module config;
import std;
import glaze;
import config.kdl_common;

namespace config {
    auto parse_tcp_proxy_outbound(kdl::Node&, TcpProxyProtocol, TcpProxyOutbound&)
        -> std::expected<void, std::string>;

    // Normalize the native spelling into a regular stream plugin. File
    // references and repeated key pins stay in their original KDL order.
    [[gnu::cold, clang::minsize]] auto parse_ssh_outbound(kdl::Node& node, TcpProxyOutbound& out)
        -> std::expected<void, std::string> {
        using namespace kdl;
        Node carrier{.name = node.name, .arguments = node.arguments};
        carrier.children.push_back(Node{.name = "library", .arguments = {{std::string{"builtin:ssh"}, {}}}});
        Node options{.name = "options"};
        for (auto& field : node.children) {
            if (field.name == "server") {
                auto& server = carrier.children.emplace_back(std::move(field));
                if (!property(server, "port"))
                    server.properties.push_back({"port", {std::uint64_t{22}, {}}});
            } else if (field.name == "user" || field.name == "host-key-sha256" ||
                       field.name == "password-file" || field.name == "private-key-file" ||
                       field.name == "private-key-passphrase-file" || field.name == "cipher" ||
                       field.name == "client-version" || field.name == "keepalive-interval-ms" ||
                       field.name == "max-sessions") {
                options.children.push_back(std::move(field));
            } else if (field.name == "tls" || field.name == "udp" || field.name == "udp-mode" ||
                       field.name == "transport" || field.name == "http-version" || field.name == "multiplex" ||
                       field.name == "finalmask" || PluginSpec::is_field(field.name)) {
                return error("unsupported SSH outbound field: ", field.name);
            } else {
                carrier.children.push_back(std::move(field));
            }
        }
        carrier.children.push_back(std::move(options));
        return parse_tcp_proxy_outbound(carrier, TcpProxyProtocol::plugin, out);
    }
}
