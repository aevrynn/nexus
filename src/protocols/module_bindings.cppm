// The registry only records which descriptors the target ships. It does
// not know any protocol options or choose a protocol-specific factory.
module;
#include "../../include/nexus/protocol_plugin.h"
#ifndef MCPP_FEATURE_PROTOCOL_MODULES
extern "C" {
#define NX_MODULE(id) const nx_protocol_v4* nx_builtin_##id(void);
#include "module_adapters.inc"
#undef NX_MODULE
}
#endif
export module relay.module_bindings;
import std;

export namespace relay::bindings {
    enum class Load : std::uint8_t { unknown, loaded, failed };

    struct Module {
        std::string_view name;
        nx_protocol_entry builtin;
        mutable std::once_flag once{};
        mutable std::expected<nx_protocol_v4 const*, std::string> result{};
#ifdef MCPP_FEATURE_PROTOCOL_MODULES
        // Informational only. The descriptor itself is published by call_once.
        mutable std::atomic<Load> status{Load::unknown};
#endif
    };

    auto find(std::string_view name) noexcept -> Module const* {
#ifdef MCPP_FEATURE_PROTOCOL_MODULES
#define NX_MODULE(id) {#id, nullptr},
#else
#define NX_MODULE(id) {#id, nx_builtin_##id},
#endif
        static constinit Module const modules[] = {
#include "module_adapters.inc"
            {{}, nullptr},
        };
#undef NX_MODULE
        if (!name.empty())
            for (auto const& item : modules)
                if (name == item.name) return &item;
        return nullptr;
    }
}
