export module desktop.workspace_store;

import std;
import desktop.workspace_models;

export namespace desktop {
    [[nodiscard]] auto make_default_workspace() -> WorkspaceDocument;

    // Ensures canonical grp_proxy, collision-free immutable tags, valid active_routing_scheme_id & active_config_mode.
    auto ensure_workspace_v2_invariants(WorkspaceDocument& doc) -> void;

    [[nodiscard]] auto workspace_to_json(WorkspaceDocument const& doc) -> std::string;
    // Strictly parses Workspace v2 JSON (`schema_version = 2`).
    [[nodiscard]] auto workspace_from_json(std::string_view text)
        -> std::expected<WorkspaceDocument, std::string>;

    [[nodiscard]] auto load_workspace(std::filesystem::path const& path) -> std::expected<WorkspaceDocument, std::string>;
    [[nodiscard]] auto save_workspace_atomic(std::filesystem::path const& path, WorkspaceDocument const& doc) -> bool;

    [[nodiscard]] auto is_safe_subscription_link(std::string_view url) noexcept -> bool;
    [[nodiscard]] auto sanitize_workspace_id(std::string_view raw) -> std::string;

    [[nodiscard]] auto make_outbound_tag(std::string_view id) -> std::string;
    [[nodiscard]] auto make_group_tag(std::string_view id) -> std::string;

    // The member IDs borrow the group and the workspace until the next mutation.
    [[nodiscard]] auto resolve_group_members_offline(WorkspaceDocument const& doc, GroupItem const& group)
        -> std::vector<std::string_view>;

    // Number equal names in workspace order, without changing the editable names or route tags.
    class OutboundLabels {
        std::unordered_map<std::string, std::string> duplicates_;

    public:
        auto refresh(std::span<OutboundItem const> outbounds) -> void;
        [[nodiscard]] auto label(OutboundItem const& ob) const noexcept -> std::string_view;
        [[nodiscard]] auto label(std::string const& tag, std::string_view fallback) const noexcept -> std::string_view;
    };

    // Borrow the document for a single refresh. Keys and results refer to the
    // unchanged document and, for unknown references, to the lookup argument.
    class WorkspaceTargetIndex {
        struct Entry {
            GroupItem const* group = nullptr;
            OutboundItem const* outbound = nullptr;
        };
        std::pmr::monotonic_buffer_resource arena_;
        std::pmr::unordered_map<std::string_view, Entry> entries_{&arena_};

    public:
        explicit WorkspaceTargetIndex(WorkspaceDocument const& doc);
        WorkspaceTargetIndex(WorkspaceDocument&&) = delete;
        struct Target {
            std::string_view ref;
            GroupItem const* group;
            OutboundItem const* outbound;
            [[nodiscard]] auto found() const noexcept -> bool { return group || outbound; }
            [[nodiscard]] auto tag() const -> std::string;
            [[nodiscard]] auto label(bool is_en, OutboundLabels const& labels) const -> std::string_view;
        };
        [[nodiscard]] auto resolve(std::string_view ref) const -> Target;
    };

    // Lookup & display helpers (NEVER leak raw ob_xxx/grp_xxx tags to normal UI!)
    [[nodiscard]] auto is_raw_config_mode(WorkspaceDocument const& doc) noexcept -> bool;
    [[nodiscard]] auto active_raw_config_id(WorkspaceDocument const& doc) noexcept -> std::string_view;
    [[nodiscard]] auto find_outbound(WorkspaceDocument const& doc, std::string_view id_or_tag) -> OutboundItem const*;
    [[nodiscard]] auto find_group(WorkspaceDocument const& doc, std::string_view id_or_tag) -> GroupItem const*;
    [[nodiscard]] auto find_routing_scheme(WorkspaceDocument const& doc, std::string_view id) -> RoutingScheme const*;
    [[nodiscard]] auto active_routing_scheme(WorkspaceDocument const& doc) -> RoutingScheme const*;
    [[nodiscard]] auto active_raw_config(WorkspaceDocument const& doc) -> RawConfigItem const*;
    [[nodiscard]] auto canonical_proxy_group(WorkspaceDocument const& doc) -> GroupItem const*;

    [[nodiscard]] auto resolve_display_name(
        WorkspaceDocument const& doc, std::string_view ref_or_tag, bool is_en = true,
        OutboundLabels const* labels = nullptr) -> std::string;
    [[nodiscard]] auto resolve_target_tag(WorkspaceDocument const& doc, std::string_view ref) -> std::string;
    [[nodiscard]] auto resolve_target_id_by_tag(WorkspaceDocument const& doc, std::string_view tag) -> std::string;
}
