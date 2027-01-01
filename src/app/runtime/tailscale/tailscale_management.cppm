module;
#include "../../../../include/nexus/protocol_mesh.h"
export module cli.tailscale_management;
import std;
import functional;
import cli.tailscale_registry;

export namespace cli::tailscale_endpoint::management {
    using Callback=functional::move_only_function<void(std::expected<void,std::string>)>;
    inline auto lookup(std::string_view tag,std::uint64_t generation=0) -> std::shared_ptr<Binding> {
        auto services=EndpointRegistry::instance().find(tag,generation);
        return services ? services->binding() : nullptr;
    }
    inline auto describe_cert_error(int rc,unsigned status=0) -> std::string {
        switch (rc) {
        case NX_MESH_BAD_DOMAIN: return "invalid certificate domain";
        case NX_MESH_FORBIDDEN: return "certificate domain not authorized by the endpoint";
        case NX_MESH_BAD_REQUEST: return "invalid DNS-01 request";
        case NX_MESH_BAD_KEY: return "invalid node key";
        case NX_MESH_HTTP_STATUS: return "DNS-01 HTTP status "+std::to_string(status);
        case NX_MESH_TIMEOUT: return "DNS-01 request timed out";
        case NX_MESH_SIZE: return "DNS-01 reply too large";
        case NX_MESH_JSON:
        case NX_MESH_SCHEMA: return "malformed DNS-01 reply";
        case NX_MESH_DISCONNECTED: return "endpoint control channel unavailable";
        default: return "endpoint certificate error";
        }
    }
    inline auto complete(void* p,int rc,unsigned status) noexcept -> void {
        std::unique_ptr<Callback> callback(static_cast<Callback*>(p));
        if (!*callback) return;
        if (rc==NX_MESH_OK) (*callback)({});
        else (*callback)(std::unexpected(describe_cert_error(rc,status)));
    }
}
