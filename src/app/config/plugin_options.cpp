// Immutable, role-specific KDL and credential references used during plugin preparation.
module config.kdl_common;
import std;
import glaze;
import utility;

namespace config::kdl {
    struct OptionBlock::Data {
        glaze::KdlDocument document;
        std::vector<std::string_view> files;
        Layout layout;

        explicit Data(glaze::KdlDocument nodes) : document(std::move(nodes)) {
            // Mirror the factory's argument/property/child order. A path may
            // occur repeatedly. No credential contents enter this index.
            auto index = [&](this auto const& visit, Node const& node, unsigned depth) -> void {
                if (depth == 256) {
                    layout.too_deep = true;
                    return;
                }
                ++layout.nodes;
                layout.arguments += node.arguments.size();
                layout.properties += node.properties.size();
                if (plugin_file_field(node.name))
                    for (auto const& v : node.arguments)
                        if (auto p = std::get_if<std::string>(&v.data)) files.emplace_back(*p);
                for (auto const& [key, v] : node.properties)
                    if (plugin_file_field(key))
                        if (auto p = std::get_if<std::string>(&v.data)) files.emplace_back(*p);
                for (auto const& child : node.children) visit(child, depth + 1);
            };
            for (auto const& node : document) index(node, 0);
        }
        Data(Data const&) = delete;
        auto operator=(Data const&) -> Data& = delete;
        ~Data() {
            // A service may have provided opaque strings in a typed block.
            // Erase them when the final configuration copy is gone.
            auto clear = [](Value& v) {
                if (auto p = std::get_if<std::string>(&v.data)) utility::secure_zero(std::span{*p});
            };
            auto wipe = [&](this auto const& visit, Node& node) -> void {
                for (auto& v : node.arguments) clear(v);
                for (auto& prop : node.properties) clear(prop.second);
                for (auto& child : node.children) visit(child);
            };
            for (auto& node : document) wipe(node);
        }
    };
    OptionBlock::OptionBlock(glaze::KdlDocument nodes)
        : data_(std::make_shared<Data>(std::move(nodes))) {}
    auto OptionBlock::parse(std::string_view input) -> std::expected<OptionBlock, std::string> {
        // Embedders may pass a block containing credentials. No source
        // excerpt or parser context may appear in a diagnostic.
        auto document = glaze::read_kdl_document(input);
        if (!document) return error("invalid plugin options document");
        OptionBlock block{std::move(*document)};
        if (block.layout().too_deep) return error("plugin options nesting is too deep");
        return block;
    }
    auto OptionBlock::nodes() const noexcept -> std::span<Node const> {
        if (!data_) return {};
        return data_->document;
    }
    auto OptionBlock::layout() const noexcept -> Layout {
        return data_ ? data_->layout : Layout{};
    }
    auto OptionBlock::files() const noexcept -> std::span<std::string_view const> {
        if (!data_) return {};
        return data_->files;
    }
    auto OptionBlock::encode() const -> std::expected<std::string, std::string> {
        if (!data_) return std::string{};
        if (data_->layout.too_deep) return error("plugin options nesting is too deep");
        auto encoded = glaze::write_kdl_document(data_->document);
        if (!encoded) return error("cannot encode plugin options");
        return std::move(*encoded);
    }
    auto OptionBlock::operator==(OptionBlock const& other) const noexcept -> bool {
        if (data_ == other.data_) return true;
        if (!data_ || !other.data_) return false;
        // Reload compares the exact values exposed to the plugin. A repeated
        // NaN is stable while the sign of zero remains observable.
        auto value_equal = [](Value const& a, Value const& b) noexcept {
            if (a.tag != b.tag) return false;
            if (auto x = std::get_if<double>(&a.data)) {
                auto y = std::get_if<double>(&b.data);
                return y && std::bit_cast<std::uint64_t>(*x) == std::bit_cast<std::uint64_t>(*y);
            }
            return a.data == b.data;
        };
        auto property_equal = [&](auto const& a, auto const& b) noexcept {
            return a.first == b.first && value_equal(a.second, b.second);
        };
        auto node_equal = [&](this auto const& equal, Node const& a, Node const& b) noexcept -> bool {
            return a.name == b.name && a.tag == b.tag &&
                   std::ranges::equal(a.arguments, b.arguments, value_equal) &&
                   std::ranges::equal(a.properties, b.properties, property_equal) &&
                   std::ranges::equal(a.children, b.children, equal);
        };
        return std::ranges::equal(data_->document, other.data_->document, node_equal);
    }
    auto plugin_files(OptionBlock const& input, std::vector<std::string_view>& files) -> std::expected<void, std::string> {
        if (input.layout().too_deep) return error("plugin options nesting is too deep");
        auto paths = input.files();
        if (!std::ranges::all_of(paths, absolute_path))
            return error("plugin credential file requires an absolute path");
        files.append_range(paths);
        return {};
    }
}
