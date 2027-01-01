// The parser records only the roles in use. Validate each once before
// opening a listener or publishing any part of the next generation.
module;
#include "../../../include/nexus/protocol_plugin.h"
export module cli.protocol_requirements;
import std;
import config;
import app.protocol_catalog;
#ifdef MCPP_FEATURE_TOR
import cli.tor_config;
#endif

export namespace cli {
    [[nodiscard]] auto require_protocols(config::Config const& cfg) -> std::expected<void, std::string> {
        for (auto const& needed : cfg.protocols) {
            auto role = needed.role == config::ProtocolRole::inbound ? NX_INBOUND :
                        needed.role == config::ProtocolRole::outbound ? NX_OUTBOUND :
                        needed.role == config::ProtocolRole::endpoint ? NX_ENDPOINT : NX_SERVICE;
            if (auto ok = protocols::require(needed.name, role); !ok) return ok;
        }
#ifdef MCPP_FEATURE_TOR
        if (cfg.services.tor) return cli::tor::validate_config(*cfg.services.tor);
#endif
        return {};
    }
}
