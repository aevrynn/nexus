// The executable can enumerate its built roles without executing a library.
module;
#include "../../../include/nexus/protocol_plugin.h"
export module app.protocol_catalog;
import std;
import relay.module_loader;

export namespace protocols {
    struct Role {
        std::string_view type;
        std::string_view module;
        std::uint32_t roles;
        std::string_view selector{};
        auto labels() const noexcept -> std::string_view;
        auto state() const -> std::string_view {
#ifdef MCPP_FEATURE_PROTOCOL_MODULES
            return relay::module_status(module);
#else
            return "builtin";
#endif
        }
    };
#include "protocol_catalog.inc"
    inline constexpr auto roles = std::span(catalog).first(std::size(catalog) - 1);
    [[nodiscard]] auto require(std::string_view type, std::uint32_t role)
        -> std::expected<void, std::string> {
        auto found = std::ranges::find(roles, type, &Role::type);
        if (found == roles.end() || !(found->roles & role))
            return std::unexpected(std::string(type) + " is not available in this build");
        auto descriptor = relay::module_descriptor(found->module, role, found->selector);
        if (!descriptor) return std::unexpected(std::move(descriptor.error()));
        return {};
    }
}
