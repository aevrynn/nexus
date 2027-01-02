module config;
import std;
import glaze;
import config.kdl_common;

namespace config {
    auto parse_httpupgrade_transport(glaze::KdlNode const&) -> std::expected<HttpUpgradeTransport,std::string>;
    auto parse_http_channel(glaze::KdlNode const&, std::string_view, bool) -> std::expected<HttpChannelProfile,std::string>;

    [[gnu::cold]] auto parse_stream_transport(glaze::KdlNode const& node, bool outbound)
        -> std::expected<std::variant<HttpUpgradeTransport, HttpTunnelTransport, HttpChannelProfile>, std::string> {
        if (node.tag || node.arguments.size() != 1 || !kdl::string(node.arguments[0]))
            return kdl::error("transport requires exactly one untagged type");
        auto type = *kdl::string(node.arguments[0]);
        if (type == "http-tunnel") {
            auto library = kdl::text_property(node, "library");
            constexpr std::string_view installed = "module:";
            if (node.properties.size() != 1 || !library ||
                !(library->starts_with(installed) ? PluginSpec::valid_protocol_id(library->substr(installed.size()))
                                                 : kdl::absolute_path(*library)))
                return kdl::error("HTTP tunnel requires an installed module ID or an absolute library path");
            return HttpTunnelTransport{std::string(*library), kdl::OptionBlock(node.children)};
        }
        if (type == "http-channel") {
            auto library = kdl::text_property(node, "library");
            constexpr std::string_view installed = "module:";
            if (node.properties.size() != 1 || !library ||
                !(library->starts_with(installed) ? PluginSpec::valid_protocol_id(library->substr(installed.size()))
                                                 : kdl::absolute_path(*library)))
                return kdl::error("HTTP channel requires an installed module ID or an absolute library path");
            auto profile = parse_http_channel(node, *library, outbound);
            if (!profile) return std::unexpected(std::move(profile.error()));
            return std::move(*profile);
        }
        if (!node.properties.empty()) return kdl::error("unexpected transport properties");
        if (type == "grpc") return HttpTunnelTransport{"module:grpc", kdl::OptionBlock(node.children)};
        if (type == "httpupgrade" || type == "websocket") {
            auto profile = parse_httpupgrade_transport(node);
            if (!profile) return std::unexpected(std::move(profile.error()));
            return std::move(*profile);
        }
        if (!PluginSpec::valid_protocol_id(type)) return kdl::error("invalid stream transport module ID");
        auto profile = parse_http_channel(node, "module:" + std::string(type), outbound);
        if (!profile) return std::unexpected(std::move(profile.error()));
        return std::move(*profile);
    }
}
