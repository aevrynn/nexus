module config;
import std;
import config.kdl_common;

namespace config {
    using namespace config::kdl;

    [[gnu::cold]] auto parse_finalmask(Node const& node) -> std::expected<CarrierTransforms, std::string> {
        if (node.tag || !node.arguments.empty() || !node.properties.empty() || node.children.empty())
            return error("invalid finalmask block");
        CarrierTransforms config;
        for (auto const& section : node.children) {
            auto* transform = section.name == "tcp" ? &config.tcp : section.name == "udp" ? &config.udp : nullptr;
            if (!transform) return error("unsupported finalmask section: ", section.name);
            if (transform->options || section.tag || !section.arguments.empty() || section.children.empty() ||
                section.properties.size() > 1)
                return error("invalid finalmask transport section: ", section.name);
            transform->library = "module:finalmask";
            if (!section.properties.empty()) {
                auto source = text_property(section, "library");
                if (!source || source->empty()) return error("invalid transform library");
                transform->library = *source;
            }
            transform->options = OptionBlock(section.children);
        }
        return config;
    }
}
