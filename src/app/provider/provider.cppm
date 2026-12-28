export module provider;
import std;
import functional;
export import provider.types;

export namespace provider {
    using SecretWriter = functional::copyable_function<std::expected<std::string, std::string>(
        std::string_view key_hint, std::string_view content)>;

    [[nodiscard]] auto parse_subscription_userinfo(std::string_view header)
        -> std::optional<SubscriptionUserinfo>;
    [[nodiscard]] auto parse_share_uri(std::string_view uri) -> std::expected<ParsedProxy, std::string>;
    [[nodiscard, gnu::cold]] auto parse_subscription(std::string_view body, ProviderFormat fmt = ProviderFormat::auto_detect,
                                          bool allow_external_files = false)
        -> std::expected<ParsedDocument, std::string>;
    [[nodiscard]] auto apply_filter(std::vector<ParsedProxy>& proxies, ProviderFilter const& filter)
        -> std::expected<void, std::string>;
    [[nodiscard]] auto emit_outbound_kdl(ParsedProxy const& proxy, SecretWriter write_secret,
                                         std::string_view fallback_ca) -> std::expected<std::string, std::string>;
    [[nodiscard, gnu::cold]] auto convert_config_to_kdl(std::string_view input, ConvertOptions const& opts)
        -> std::expected<std::pair<std::string, std::vector<std::string>>, std::string>;
    // The proxy and secret paths are borrowed for this call only. A structured
    // node uses placeholder KDL and has no on-disk secrets to adopt.
    using ConvertedNodeSink = functional::function_ref<void(ParsedProxy const& proxy, bool structured,
        std::string&& kdl, std::span<std::string const> secret_files)>;
    [[nodiscard, gnu::cold]] auto visit_converted_nodes(std::string_view input, ConvertOptions const& opts,
        ConvertedNodeSink emit) -> std::expected<std::vector<std::string>, std::string>;
    [[nodiscard, gnu::cold]] auto convert_config_to_nodes_json(std::string_view input, ConvertOptions const& opts)
        -> std::expected<std::pair<std::string, std::vector<std::string>>, std::string>;
    using ProviderKdlViews = std::map<std::string_view, std::span<std::pair<std::string, std::string> const>>;
    [[nodiscard, gnu::cold]] auto expand_provider_views(std::string_view raw_kdl, ProviderKdlViews const& providers)
        -> std::expected<std::string, std::string>;
    [[nodiscard, gnu::cold]] inline auto expand_providers_in_kdl(
        std::string_view raw_kdl,
        std::map<std::string, std::vector<std::pair<std::string, std::string>>> const& providers)
        -> std::expected<std::string, std::string> {
        ProviderKdlViews views;
        for (auto const& [name, outbounds] : providers) views.emplace(name, outbounds);
        return expand_provider_views(raw_kdl, views);
    }
}
