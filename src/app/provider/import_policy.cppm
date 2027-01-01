// Native libraries are only selected by a local configuration.
export module provider.import_policy;
import std;
import glaze;

export namespace provider {
    // Apply this only to source protocol selectors, never to the resolved
    // module name derived from a native protocol by the configuration layer.
    inline auto plugin_selector(std::string_view value) noexcept -> bool {
        while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front()))) value.remove_prefix(1);
        while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back()))) value.remove_suffix(1);
        auto equal = [](char c, char lower) {
            return (c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c) == lower;
        };
        using namespace std::string_view_literals;
        return std::ranges::equal(value, "plugin"sv, equal) ||
               std::ranges::starts_with(value, "builtin:"sv, equal) ||
               value.starts_with('/') || value.starts_with('\\') ||
               (value.size() >= 3 && value[1] == ':' && (value[2] == '/' || value[2] == '\\'));
    }

    inline auto plugin_directive(glaze::KdlNode const& node) noexcept -> bool {
        if (node.name == "plugin" || node.name == "libraries" || node.name == "library") return true;
        for (auto const& [key, value] : node.properties) {
            if (key == "library") return true;
            if (key != "type") continue;
            auto type = std::get_if<std::string>(&value.data);
            if (type && plugin_selector(*type)) return true;
        }
        return false;
    }

    // Inspect source nodes before any translation to built-in module
    // options. A nested selector has the same trust boundary as its parent.
    inline auto contains_plugin_directive(glaze::KdlNode const& node) noexcept -> bool {
        return plugin_directive(node) || std::ranges::any_of(node.children, contains_plugin_directive);
    }
}
