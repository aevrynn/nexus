#pragma once

namespace tunnel_test {
    // KDL parsing preserves protocol options. At activation, bind those exact
    // options with valid credentials and let the selected module validate them.
    static auto field(config::PluginSpec const& spec, std::string_view group, std::string_view key)
        -> glaze::KdlNode const* {
        auto nodes = spec.structured_options.nodes();
        if (!group.empty()) {
            auto entry = std::ranges::find(nodes, group, &glaze::KdlNode::name);
            if (entry == nodes.end()) return nullptr;
            nodes = entry->children;
        }
        auto value = std::ranges::find(nodes, key, &glaze::KdlNode::name);
        return value == nodes.end() ? nullptr : &*value;
    }

    static auto text(config::PluginSpec const& spec, std::string_view group, std::string_view key,
        std::string_view expected) -> bool {
        auto value = field(spec, group, key);
        auto str = value ? config::kdl::scalar(*value) : nullptr;
        return str && *str == expected;
    }

    static auto number(config::PluginSpec const& spec, std::string_view group, std::string_view key)
        -> std::optional<std::uint64_t> {
        auto value = field(spec, group, key);
        return value ? config::kdl::integer(*value) : std::nullopt;
    }

    static auto flag(config::PluginSpec const& spec, std::string_view key) -> std::optional<bool> {
        auto value = field(spec, "quic", key);
        return value ? config::kdl::boolean(*value) : std::nullopt;
    }

    using File = std::pair<std::string_view, stream_test::Credential const*>;
    [[maybe_unused]] static auto bind_files(config::PluginSpec& spec, std::initializer_list<File> files) -> void {
        if (!spec.structured_options || !spec.options.empty())
            throw std::runtime_error("expected structured tunnel settings");
        auto nodes = spec.structured_options.nodes();
        glaze::KdlDocument document(nodes.begin(), nodes.end());
        auto bind = [&](glaze::KdlValue& value) {
            auto* path = std::get_if<std::string>(&value.data);
            if (!path) return;
            for (auto const& [original, file] : files) {
                if (*path != original) continue;
                *path = file->path.string();
                break;
            }
        };
        auto visit = [&](this auto&& self, glaze::KdlNode& node) -> void {
            for (auto& value : node.arguments) bind(value);
            for (auto& [key, value] : node.properties) bind(value);
            for (auto& child : node.children) self(child);
        };
        for (auto& node : document) visit(node);
        spec.structured_options = std::move(document);
    }

#ifdef MCPP_FEATURE_HY2_CLIENT
    static auto prepare_quic(config::PluginSpec spec, bool server) {
        static const stream_test::Credential password("hysteria-test-password");
        static const stream_test::Credential mask("hysteria-test-mask");
        bind_files(spec, {{"/tmp/pass", &password}, {"/tmp/obfs", &mask}});
        return relay::quic_app::Binding::load(spec, server, nullptr);
    }

    static auto valid_quic_outbound(std::string_view source) -> bool {
        auto cfg = config::parse_kdl(source);
        if (!cfg || cfg->quic_app_outbounds.size() != 1) return false;
        return bool(prepare_quic(cfg->quic_app_outbounds.front().config.plugin, false));
    }
#endif

#ifdef MCPP_FEATURE_VLESS
    static auto accepts_vless(std::string_view source, bool server) -> bool {
        auto cfg = config::parse_kdl(source);
        if (!cfg) return false;
        static const stream_test::Credential first("e3aabd9c-007d-4731-9098-a92978a08a0f");
        static const stream_test::Credential second("a4243d75-0bd6-40a8-a04d-7f589f25f1c8");
        auto spec = server ? *cfg->inbounds.front().plugin : *cfg->tcp_proxy_outbounds.front().config.plugin;
        bind_files(spec, {{"/a", &first}, {"/b", &second}, {"/tmp/edge.uuid", &first}});
        return bool(relay::plugin::load(spec, server, false, true));
    }
#endif

#ifdef MCPP_FEATURE_SNELL
    static auto accepts_snell(config::PluginSpec spec) -> bool {
        static const stream_test::Credential secret("snell-test-credential");
        bind_files(spec, {{"/tmp/sn.psk", &secret}});
        return bool(relay::plugin::load(spec, true, false));
    }
#endif
}
