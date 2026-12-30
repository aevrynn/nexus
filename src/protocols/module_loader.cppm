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

    enum class Load { untried, loaded, failed };
    template<Name name> inline std::atomic<Load> state{};
    auto probe(char const* name) -> std::string_view;

    // One resident handle per library, shared across signatures and callers.
    // Local static initialization serializes only users of this module.
    template<Name name>
    auto library() -> Result const& {
        static auto const handle = [] {
            auto result = open(name.value);
            state<name>.store(result ? Load::loaded : Load::failed, std::memory_order_relaxed);
            return result;
        }();
        return handle;
    }
}

export namespace relay {
    // Reading the status must never initialize library<name>().
    template<module_detail::Name name>
    auto module_status() -> std::string_view {
        using namespace module_detail;
        auto loaded = state<name>.load(std::memory_order_relaxed);
        if (loaded == Load::loaded) return "loaded";
        if (loaded == Load::failed) return "failed";
        return probe(name.value);
    }

    template<class Fn, module_detail::Name name>
    auto module_entry(char const* symbol) -> std::expected<Fn*,std::string> {
        auto result = module_detail::resolve(module_detail::library<name>(),name.value,symbol);
        if (!result) {
            module_detail::state<name>.store(module_detail::Load::failed, std::memory_order_relaxed);
            return std::unexpected(std::move(result.error()));
        }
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
                !nx_protocol_v3_has(table, offsetof(nx_protocol_v3, capabilities), sizeof(table->capabilities))) {
                module_detail::state<name>.store(module_detail::Load::failed, std::memory_order_relaxed);
                return std::unexpected(std::string("invalid protocol descriptor: ") + name.value);
            }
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
    auto locate(char const* name) -> std::filesystem::path {
        static auto const parent = []() -> std::filesystem::path {
            std::error_code ec;
            auto exe = std::filesystem::read_symlink("/proc/self/exe",ec);
            if (ec || !exe.is_absolute()) return {};
            return exe.parent_path();
        }();
        if (parent.empty()) return {};
        auto file = std::string("nxd-") + name + ".so";
        auto path = parent / file;
        // A packaged executable can live in any prefix. Stop at the first
        // existing module: never hide a broken installation with another copy.
        if (parent.filename() == "bin") {
            for (auto lib : {"lib", "lib64"}) {
                auto candidate = parent.parent_path() / lib / "nexus" / file;
                std::error_code ec;
                auto status = std::filesystem::symlink_status(candidate, ec);
                if (status.type() == std::filesystem::file_type::not_found) continue;
                path = std::move(candidate);
                break;
            }
        }
        return path;
    }

    auto probe(char const* name) -> std::string_view {
        auto path = locate(name);
        if (path.empty()) return "unknown";
        std::error_code ec;
        auto status = std::filesystem::status(path, ec);
        if (status.type() == std::filesystem::file_type::not_found) return "missing";
        return std::filesystem::is_regular_file(status) ? "present" : "unknown";
    }

    auto open(char const* name) -> Result {
        auto path = locate(name);
        if (path.empty()) return std::unexpected("cannot locate executable for protocol module");
        if (auto handle = dlopen(path.c_str(),RTLD_NOW | RTLD_LOCAL)) return handle;
        auto reason = dlerror();
        return std::unexpected(std::string(reason ? reason : "cannot load protocol module") +
            "; install the matching module and restart nxd");
    }

    auto resolve(Result const& library, char const* name, char const* symbol) -> Result {
        if (!library) return std::unexpected(library.error());
        if (auto entry = dlsym(*library,symbol)) return entry;
        return std::unexpected(std::string("incompatible protocol module nxd-") + name + ".so: missing " + symbol + "; restart nxd after replacement");
    }
}
