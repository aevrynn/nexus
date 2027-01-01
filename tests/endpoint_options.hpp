#pragma once

// Import and workspace tests must remain usable without loading protocol
// modules or opening secret files. Inspect the KDL sent to the plugin.
namespace endpoint_options {
    using Node = config::kdl::Node;
    using View = std::span<Node const>;

    struct Fields {
        // A child can outlive the Profile that produced it. Pin its immutable
        // KDL document alongside the borrowed span, including for temporaries.
        config::kdl::OptionBlock block;
        View nodes;

        [[nodiscard]] auto find(this Fields const& self, std::string_view name, std::size_t index = 0) -> Node const* {
            for (auto const& node : self.nodes) {
                if (node.name != name) continue;
                if (!index) return &node;
                --index;
            }
            return nullptr;
        }
        [[nodiscard]] auto count(this Fields const& self, std::string_view name) -> std::size_t {
            return std::ranges::count(self.nodes, name, &Node::name);
        }
        [[nodiscard]] auto arity(this Fields const& self, std::string_view name) -> std::size_t {
            auto* node = self.find(name);
            return node ? node->arguments.size() : 0;
        }
        [[nodiscard]] auto text(this Fields const& self, std::string_view name, std::size_t arg = 0) -> std::string_view {
            auto* node = self.find(name);
            if (!node || node->arguments.size() <= arg) return {};
            auto* value = config::kdl::string(node->arguments[arg]);
            return value ? std::string_view(*value) : std::string_view{};
        }
        [[nodiscard]] auto number(this Fields const& self, std::string_view name, std::size_t arg = 0)
            -> std::optional<std::uint64_t> {
            auto* node = self.find(name);
            if (!node || node->arguments.size() <= arg) return std::nullopt;
            return config::kdl::integer(node->arguments[arg]);
        }
        [[nodiscard]] auto enabled(this Fields const& self, std::string_view name) -> bool {
            auto* node = self.find(name);
            return node && config::kdl::boolean(*node).value_or(false);
        }
        [[nodiscard]] auto property(this Fields const& self, std::string_view name, std::string_view key,
                                    std::size_t index = 0) -> std::string_view {
            auto* node = self.find(name, index);
            auto* value = node ? config::kdl::text_property(*node, key) : nullptr;
            return value ? std::string_view(*value) : std::string_view{};
        }
        [[nodiscard]] auto property_number(this Fields const& self, std::string_view name, std::string_view key,
                                           std::size_t index = 0) -> std::optional<std::uint64_t> {
            auto* node = self.find(name, index);
            auto* value = node ? config::kdl::property(*node, key) : nullptr;
            return value ? config::kdl::integer(*value) : std::nullopt;
        }
        [[nodiscard]] auto child(this Fields const& self, std::string_view name, std::size_t index = 0)
            -> Fields {
            auto* node = self.find(name, index);
            return {self.block, node ? View(node->children) : View{}};
        }
    };

    struct Profile : Fields {
        explicit Profile(config::PluginSpec const& spec)
            : Fields{spec.structured_options, spec.structured_options.nodes()} {
            if (!block || !spec.options.empty()) {
                std::cerr << "FAIL: expected structured endpoint options\n";
                std::exit(1);
            }
        }

        [[nodiscard]] auto remote_count(this Profile const& self) -> std::size_t {
            auto* group = self.find("servers");
            return group ? group->children.size() : self.count("server");
        }
        [[nodiscard]] auto remote_transport(this Profile const& self, std::size_t index) -> std::string_view {
            if (auto* group = self.find("servers")) {
                if (index >= group->children.size()) return {};
                auto* mode = config::kdl::text_property(group->children[index], "transport");
                return mode ? std::string_view(*mode) : std::string_view{};
            }
            return self.property("server", "transport", index);
        }
    };
}
