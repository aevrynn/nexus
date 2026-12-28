export module provider.workspace_json;
import std;
import glaze;
import provider.workspace_types;

export namespace provider {
    enum class WorkspaceJsonMode { complete, compact };

    // Only protocol records have schema-defined defaults. Keep the envelope,
    // identities, group membership and roots explicit in both encodings.
    template<class T>
    [[nodiscard]] auto write_workspace_json(T const& value, WorkspaceJsonMode mode = WorkspaceJsonMode::complete)
        -> glaze::WriteResult {
        constexpr auto options = glaze::opts_omit_defaults<WorkspaceNode, WorkspaceTls, WorkspaceTransport,
            WorkspaceMultiplex, WorkspaceNodeExtra, WorkspaceWireGuardPeer, WorkspaceOvpnPullFilter>{};
        glaze::json_defaults_context ctx{};
        ctx.omit_defaults = mode == WorkspaceJsonMode::compact;
        std::string output;
        if (auto err = glaze::write<options>(value, output, ctx)) return glaze::unexpected(err);
        return output;
    }
}
