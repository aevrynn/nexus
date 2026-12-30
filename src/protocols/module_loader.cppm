module;
#include <dlfcn.h>
#include "../../include/nexus/protocol_plugin.h"
export module relay.module_loader;
import std;

namespace relay::module_detail {
    template<std::size_t N>
    struct Name {
        char value[N];
        consteval Name(char const (&name)[N]) { std::copy_n(name,N,value); }
    };

    using Result = std::expected<void*,std::string>;
    auto open(char const* name) -> Result;
    auto resolve(Result const& library, char const* name, char const* symbol) -> Result;

    // One resident handle per library, shared across signatures and callers.
    // Local static initialization serializes only users of this module.
    template<Name name>
    auto library() -> Result const& {
        static auto const handle = open(name.value);
        return handle;
    }
}

export namespace relay {
    template<class Fn, module_detail::Name name>
    auto module_entry(char const* symbol) -> std::expected<Fn*,std::string> {
        auto result = module_detail::resolve(module_detail::library<name>(),name.value,symbol);
        if (!result) return std::unexpected(std::move(result.error()));
        return reinterpret_cast<Fn*>(*result);
    }

    // The public entry is common to all roles of the same module.
    template<module_detail::Name name>
    auto module_descriptor() -> std::expected<nx_protocol_v3 const*, std::string> const& {
        static auto const api = []() -> std::expected<nx_protocol_v3 const*, std::string> {
            auto entry = module_entry<decltype(nexus_protocol), name>("nexus_protocol");
            if (!entry) return std::unexpected(entry.error());
            auto* table = (*entry)();
            if (!table || table->version != NX_PROTOCOL_ABI ||
                !nx_protocol_v3_has(table, offsetof(nx_protocol_v3, capabilities), sizeof(table->capabilities)))
                return std::unexpected(std::string("invalid protocol descriptor: ") + name.value);
            return table;
        }();
        return api;
    }

    // Validate the descriptor and bind the matched pair once per resource.
    template<module_detail::Name name, std::uint32_t scope>
    auto module_resource() -> nx_resource_v1 const* {
        static auto const* resource = []() -> nx_resource_v1 const* {
            auto const& api = module_descriptor<name>();
            return api ? nx_protocol_resource(*api, scope) : nullptr;
        }();
        return resource;
    }

}

module :private;

namespace relay::module_detail {
    auto open(char const* name) -> Result {
        static auto const dir = []() -> std::filesystem::path {
            std::error_code ec;
            auto exe = std::filesystem::read_symlink("/proc/self/exe",ec);
            if (ec || !exe.is_absolute()) return {};
            auto parent = exe.parent_path();
            std::array<std::filesystem::path,4> candidates{
                parent,
                parent / "../lib/nexus",
                parent / "../lib64/nexus",
                parent == "/usr/bin" ? std::filesystem::path("/usr/lib/nexus") : std::filesystem::path{}
            };
            for (auto const& candidate : candidates) {
                if (candidate.empty()) continue;
                std::error_code probe;
                if (std::filesystem::exists(candidate, probe) && std::filesystem::is_directory(candidate, probe))
                    return std::filesystem::weakly_canonical(candidate, probe);
            }
            return parent;
        }();
        if (dir.empty()) return std::unexpected("cannot locate executable for protocol module");
        auto file = dir / (std::string("nxd-") + name + ".so");
        if (auto handle = dlopen(file.c_str(),RTLD_NOW | RTLD_LOCAL)) return handle;
        auto reason = dlerror();
        return std::unexpected(reason ? reason : "cannot load protocol module");
    }

    auto resolve(Result const& library, char const* name, char const* symbol) -> Result {
        if (!library) return std::unexpected(library.error());
        if (auto entry = dlsym(*library,symbol)) return entry;
        return std::unexpected(std::string("incompatible protocol module nxd-") + name + ".so: missing " + symbol);
    }
}
