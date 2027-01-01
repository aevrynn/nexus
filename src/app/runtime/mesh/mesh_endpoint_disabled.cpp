// Disabled implementation for cli.mesh_endpoint when mesh-endpoint is not enabled.
module cli.mesh_endpoint;
import std;
import relay;

namespace cli::mesh_endpoint {
    auto make_userspace(Config, ExitLinks*) -> std::expected<relay::MeshLink, std::string> {
        return std::unexpected("Mesh endpoint is unavailable in this build");
    }
    auto make_system_service(Config) -> std::expected<SystemService, std::string> {
        return std::unexpected("Mesh endpoint is unavailable in this build");
    }
}
