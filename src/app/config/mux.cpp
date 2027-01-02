// KDL parser for inbound and outbound generic multiplex configuration.
module config;
import std;
import glaze;
import config.kdl_common;

namespace config {
    using namespace config::kdl;

    static auto multiplex_library(Node const& node) -> std::expected<std::string, std::string> {
        if (node.tag || !node.arguments.empty() || node.properties.size() > 1)
            return error("invalid multiplex block");
        if (node.properties.empty()) return std::string{};
        auto value = text_property(node, "library");
        if (!value || !(value->starts_with("module:") ? valid_name(value->substr(7)) : absolute_path(*value)))
            return error("multiplex library must be an installed module ID or an absolute path");
        return *value;
    }

    auto parse_outbound_multiplex(Node const& node) -> std::expected<MultiplexConfig, std::string> {
        auto library = multiplex_library(node);
        if (!library) return std::unexpected(std::move(library.error()));
        MultiplexConfig cfg;
        auto explicit_library = !library->empty();
        if (explicit_library) cfg.library = std::move(*library);
        glaze::KdlDocument options;
        cfg.enabled = true;
        bool seen_enabled = false, seen_proto = false, seen_max_conn = false;
        bool seen_min_streams = false, seen_max_streams = false, seen_padding = false, seen_only_tcp = false;
        for (auto const& child : node.children) {
            if (child.name == "enabled") {
                auto v = boolean(child);
                if (seen_enabled || !v) return error("invalid multiplex enabled flag");
                cfg.enabled = *v;
                seen_enabled = true;
            } else if (child.name == "protocol") {
                auto v = scalar(child);
                if (explicit_library || seen_proto || !v) return error("invalid multiplex protocol");
                if (*v == "smux")
                    options.push_back(Node{.name = "wire-version", .arguments = {{std::int64_t{1}, {}}}});
                else if (*v == "h2mux") cfg.library = "module:h2mux";
                else if (*v != "smux-v2") return error("unsupported multiplex protocol: ", *v);
                seen_proto = true;
            } else if (child.name == "max-connections") {
                auto v = integer(child);
                if (seen_max_conn || !v || *v < 1 || *v > std::numeric_limits<std::uint32_t>::max())
                    return error("multiplex max-connections must be >= 1");
                cfg.max_connections = static_cast<std::uint32_t>(*v);
                options.push_back(child);
                seen_max_conn = true;
            } else if (child.name == "min-streams") {
                auto v = integer(child);
                if (seen_min_streams || !v || *v < 1 || *v > std::numeric_limits<std::uint32_t>::max())
                    return error("multiplex min-streams must be >= 1");
                cfg.min_streams = static_cast<std::uint32_t>(*v);
                seen_min_streams = true;
            } else if (child.name == "max-streams") {
                auto v = integer(child);
                if (seen_max_streams || !v || *v > std::numeric_limits<std::uint32_t>::max())
                    return error("multiplex max-streams must be 0..4294967295");
                cfg.max_streams = static_cast<std::uint32_t>(*v);
                options.push_back(child);
                seen_max_streams = true;
            } else if (child.name == "padding") {
                auto v = boolean(child);
                if (seen_padding || !v) return error("invalid multiplex padding flag");
                options.push_back(child);
                seen_padding = true;
            } else if (child.name == "only-tcp") {
                auto v = boolean(child);
                if (seen_only_tcp || !v) return error("invalid multiplex only-tcp flag");
                cfg.only_tcp = *v;
                seen_only_tcp = true;
            } else if (explicit_library) {
                options.push_back(child);
            } else {
                return error("unsupported multiplex field: ", child.name);
            }
        }
        if (seen_min_streams && !seen_max_streams) cfg.max_streams = 0;
        if (cfg.max_streams > 0 && cfg.min_streams > cfg.max_streams)
            return error("multiplex min-streams cannot exceed max-streams");
        if (!options.empty()) cfg.options = OptionBlock(std::move(options));
        return cfg;
    }

    auto parse_inbound_multiplex(Node const& node) -> std::expected<InboundMultiplexConfig, std::string> {
        auto library = multiplex_library(node);
        if (!library) return std::unexpected(std::move(library.error()));
        InboundMultiplexConfig cfg;
        auto explicit_library = !library->empty();
        cfg.libraries = explicit_library ? std::vector<std::string>{std::move(*library)}
                                        : std::vector<std::string>{"module:smux", "module:h2mux"};
        glaze::KdlDocument options;
        cfg.enabled = true;
        bool seen_enabled = false, seen_padding = false, seen_max_streams = false;
        for (auto const& child : node.children) {
            if (child.name == "enabled") {
                auto v = boolean(child);
                if (seen_enabled || !v) return error("invalid inbound multiplex enabled flag");
                cfg.enabled = *v;
                seen_enabled = true;
            } else if (child.name == "padding") {
                auto v = boolean(child);
                if (seen_padding || !v) return error("invalid inbound multiplex padding flag");
                options.push_back(child);
                seen_padding = true;
            } else if (child.name == "max-streams") {
                auto v = integer(child);
                if (seen_max_streams || !v || *v > std::numeric_limits<std::uint32_t>::max())
                    return error("inbound multiplex max-streams must be 0..4294967295");
                options.push_back(child);
                seen_max_streams = true;
            } else if (explicit_library) {
                options.push_back(child);
            } else {
                return error("unsupported inbound multiplex field: ", child.name);
            }
        }
        if (!options.empty()) cfg.options = OptionBlock(std::move(options));
        return cfg;
    }
}
