// Native libraries are only selected by a local configuration.
export module provider.import_policy;
import std;
import glaze;

export namespace provider {
    inline auto plugin_directive(glaze::KdlNode const& node) noexcept -> bool {
        if (node.name == "plugin" || node.name == "libraries" || node.name == "library") return true;
        for (auto const& [key, value] : node.properties) {
            if (key == "library") return true;
            if (key != "type") continue;
            auto type = std::get_if<std::string>(&value.data);
            if (type && *type == "plugin") return true;
        }
        return false;
    }
}
