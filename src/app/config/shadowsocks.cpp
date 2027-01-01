// Native configuration spelling for the public keyed stream and packet roles.
// Carrier fields go through exactly the same parser as explicit libraries.
module config;
import std;
import glaze;
import config.kdl_common;

namespace config {
    auto parse_tcp_proxy_outbound(kdl::Node&, TcpProxyProtocol, TcpProxyOutbound&)
        -> std::expected<void, std::string>;

    auto shadowsocks_outbound(kdl::Node& node, TcpProxyOutbound& result)
        -> std::expected<void, std::string> {
        using namespace kdl;
        Node carrier{.name = node.name, .arguments = node.arguments};
        carrier.children.reserve(node.children.size() + 1);
        carrier.children.push_back(Node{.name = "library", .arguments = {{std::string("builtin:shadowsocks"), {}}}});
        std::optional<std::string> method, primary;
        std::vector<std::string> identities;
        bool framed = false, native = false;
        for (auto& child : node.children) {
            if (child.name == "method") {
                auto name = scalar(child);
                if (method || !name || name->empty()) return error("invalid or duplicate shadowsocks method");
                method = *name;
            } else if (child.name == "key-file" || child.name == "identity-key-file") {
                auto file = scalar(child);
                if (!file || !absolute_path(*file)) return error("expected absolute shadowsocks key path");
                if (child.name == "key-file") {
                    if (primary) return error("duplicate shadowsocks key-file");
                    primary = *file;
                } else {
                    if (std::ranges::contains(identities, *file)) return error("duplicate shadowsocks identity key");
                    identities.push_back(*file);
                }
            } else if (child.name == "udp-over-tcp") {
                auto mode = scalar(child);
                if (std::exchange(framed, true) || !mode || *mode != "v2")
                    return error("shadowsocks udp-over-tcp requires v2");
            } else if (child.name == "udp-mode") {
                auto mode = scalar(child);
                if (std::exchange(native, true) || !mode || *mode != "native")
                    return error("shadowsocks udp-mode requires native");
            } else {
                if (PluginSpec::is_field(child.name) || child.name == "udp" || child.name == "tls" ||
                    child.name == "transport" || child.name == "finalmask" || child.name == "authentication")
                    return error("unsupported shadowsocks node: ", child.name);
                carrier.children.push_back(std::move(child));
            }
        }
        if (!method || !primary) return error("shadowsocks requires method and key-file");
        if (framed && native) return error("choose either native UDP or UDP over TCP");
        if (auto ok = parse_tcp_proxy_outbound(carrier, TcpProxyProtocol::plugin, result); !ok) return ok;
        auto& spec = *result.plugin;
        spec.options = std::move(*method);
        spec.native_datagrams = native;
        result.udp = native || framed;
        auto& files = spec.host.emplace().key_files;
        files.reserve(1 + identities.size());
        files.push_back(std::move(*primary));
        for (auto& file : identities) files.push_back(std::move(file));
        return {};
    }
}
