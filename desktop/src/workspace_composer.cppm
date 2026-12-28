export module desktop.workspace_composer;

import std;
import provider.workspace_compose;
import desktop.workspace_models;

export namespace desktop {
    using provider::WorkspaceComposeResult;

    struct LiveSwitchDecision {
        bool can_live_switch = false;
        std::string selector_tag;
        std::string target_tag;
    };

    [[nodiscard]] auto resolve_live_switch_tag(WorkspaceDocument const& doc, std::string_view target_id_or_tag) -> std::string;

    [[nodiscard]] auto decide_live_group_switch(
        bool core_running,
        std::string_view running_selector_tag,
        std::span<std::string const> running_selector_members,
        std::string_view target_tag) -> LiveSwitchDecision;

    struct OvpnImport {
        std::vector<OutboundItem> outbounds;
        std::vector<std::string> warnings;
    };

    [[nodiscard]] auto read_ovpn_file(std::filesystem::path const& path) -> std::expected<std::string, std::string>;
    [[nodiscard]] auto convert_ovpn(std::string_view input, std::filesystem::path const& secrets_dir)
        -> std::expected<OvpnImport, std::string>;
}
