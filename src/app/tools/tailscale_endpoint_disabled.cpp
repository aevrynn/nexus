// Disabled implementation for cli.tailscale_endpoint when tailscale-endpoint is not enabled.
module cli.tailscale_endpoint;
import std;
import relay;

namespace cli::tailscale_endpoint {
    auto make_userspace(Config, ExitLinks*) -> std::expected<relay::MeshLink, std::string> {
        return std::unexpected("Tailscale endpoint is unavailable in this build");
    }
    auto make_system_service(Config) -> std::expected<SystemService, std::string> {
        return std::unexpected("Tailscale endpoint is unavailable in this build");
    }
}
