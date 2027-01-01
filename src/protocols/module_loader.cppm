module;
#ifdef NEXUS_PROTOCOL_WINDOWS
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(NEXUS_PROTOCOL_PLUGINS) || defined(NEXUS_PROTOCOL_ANDROID)
#include <dlfcn.h>
#endif
#include "../../include/nexus/protocol_plugin.h"
export module relay.module_loader;
import std;
import relay.module_bindings;
import relay.module_contract;

export namespace relay {
    using ModuleDescriptor = std::expected<nx_protocol_v4 const*, std::string>;
    auto module_descriptor(std::string_view name, std::uint32_t required = 0,
                           std::string_view protocol = {}) -> ModuleDescriptor;
    auto module_dependency(nx_protocol_v4 const* self, char const* name, std::uint32_t required) noexcept
        -> nx_protocol_v4 const*;
    auto register_module(nx_protocol_v4 const* api) -> bool;
    auto module_status(std::string_view name) -> std::string_view;
    auto plugin_descriptor(std::string const& library, std::string_view protocol, std::uint32_t required) -> ModuleDescriptor;
}

module :private;

namespace relay {
    namespace {
        using Api = nx_protocol_v4 const*;
        using Path = std::filesystem::path;
        struct Entry {
            std::once_flag once;
            ModuleDescriptor result;
        };
        using Load = bindings::Load;
        struct Registry {
            std::mutex mutex;
            std::map<std::string, Api, std::less<>> statics;
            std::map<Path, Entry> files;
            std::map<void*, Entry> images;
            std::map<Api, Entry> graphs;
            std::map<Api, std::map<std::string, Entry, std::less<>>> protocols;
            std::map<std::string, Entry, std::less<>> packaged;
            std::map<std::string, Load, std::less<>> status;
        };
        auto registry() -> Registry& {
            static Registry data;
            return data;
        }
        auto set_status(std::string_view name, Load state, bindings::Module const* entry) -> void {
#ifdef MCPP_FEATURE_PROTOCOL_MODULES
            if (entry) {
                entry->status.store(state, std::memory_order_relaxed);
                return;
            }
            auto& r = registry();
            std::lock_guard lock(r.mutex);
            r.status.insert_or_assign(std::string(name), state);
#endif
        }
        auto set_status(std::string_view name, Load state) -> void {
#ifdef MCPP_FEATURE_PROTOCOL_MODULES
            set_status(name, state, bindings::find(name));
#endif
        }
        auto registered(std::string_view name) -> Api {
            auto& r = registry();
            std::lock_guard lock(r.mutex);
            auto it = r.statics.find(name);
            return it == r.statics.end() ? nullptr : it->second;
        }

#ifdef NEXUS_PROTOCOL_WINDOWS
        // KDL paths are UTF-8. A narrow filesystem::path uses the process
        // code page on Windows, which can resolve a different filename.
        auto native_path(std::string_view text) -> Path {
            if (text.empty() || text.size() > std::numeric_limits<int>::max()) return {};
            auto const bytes = static_cast<int>(text.size());
            auto const count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), bytes, nullptr, 0);
            if (!count) return {};
            std::wstring wide(count, L'\0');
            if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), bytes, wide.data(), count) != count)
                return {};
            return Path(std::move(wide));
        }
#endif

#ifdef MCPP_FEATURE_PROTOCOL_MODULES
        struct Program {
            std::filesystem::path directory;
            bool tools = false;
        };

        auto program() -> Program const& {
            static auto const self = []() -> Program {
#ifdef NEXUS_PROTOCOL_WINDOWS
                std::wstring buffer(256, L'\0');
                for (;;) {
                    auto length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
                    if (!length) return {};
                    if (length < buffer.size()) {
                        buffer.resize(length);
                        auto exe = std::filesystem::path(buffer);
                        return {exe.parent_path(), exe.filename() == L"nxc.exe"};
                    }
                    if (buffer.size() >= 32768) return {};
                    buffer.resize(buffer.size() * 2);
                }
#else
                std::error_code ec;
                auto exe = std::filesystem::read_symlink("/proc/self/exe", ec);
                if (ec || !exe.is_absolute()) return {};
                return {exe.parent_path(), exe.filename() == "nxc"};
#endif
            }();
            return self;
        }

        auto locate(std::string const& name) -> std::filesystem::path {
            auto const& [parent, tools] = program();
            if (parent.empty()) return {};
#if defined(NEXUS_PROTOCOL_WINDOWS)
            return parent / (std::string("nxd-") + name + ".dll");
#elif defined(NEXUS_PROTOCOL_ANDROID)
            // The signed package installs its PIE and modules in nativeLibraryDir.
            // Never consult the current directory, subscriptions or a system prefix.
            return parent / (std::string("libnxd-") + name + ".so");
#else
            auto file = std::string("nxd-") + name + ".so";
            auto path = parent / file;
            // A packaged executable can live in any prefix. Stop at the first
            // existing module: never hide a broken installation with another copy.
            if (parent.filename() == "bin") {
                for (auto lib : {"lib", "lib64"}) {
                    // Independently installed nxc and nxd may be different builds.
                    auto candidate = parent.parent_path() / lib / (tools ? "nexus-tools" : "nexus") / file;
                    std::error_code ec;
                    auto status = std::filesystem::symlink_status(candidate, ec);
                    if (status.type() == std::filesystem::file_type::not_found) continue;
                    path = std::move(candidate);
                    break;
                }
            }
            return path;
#endif
        }

        auto recovery() -> char const* {
            return program().tools ? " (install the matching module and retry nxc)"
                                   : " (install the matching module and restart nxd)";
        }
#endif

        auto binding_error(std::string_view name, std::string const& error) -> std::string {
#ifdef MCPP_FEATURE_PROTOCOL_MODULES
            return "incompatible protocol module " + locate(std::string(name)).filename().string() + ": " + error + recovery();
#else
            return "incompatible protocol module " + std::string(name) + ": " + error;
#endif
        }

        auto inspect(nx_protocol_entry entry) -> ModuleDescriptor {
            if (!entry) return std::unexpected("missing nexus_protocol export");
            try {
                auto* api = entry();
                if (auto error = contract::invalid(api); !error.empty()) return std::unexpected(std::string(error));
                return api;
            } catch (...) { return std::unexpected("protocol entry threw an exception"); }
        }

        auto open_library(Path const& path) -> ModuleDescriptor {
#if defined(NEXUS_PROTOCOL_WINDOWS) || defined(NEXUS_PROTOCOL_PLUGINS) || defined(NEXUS_PROTOCOL_ANDROID)
#ifdef NEXUS_PROTOCOL_WINDOWS
            auto handle = LoadLibraryExW(path.c_str(), nullptr,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (!handle) return std::unexpected("cannot load plugin (Windows error " + std::to_string(GetLastError()) + ")");
#else
            auto* handle = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
            if (!handle) {
                auto* reason = dlerror();
                return std::unexpected(reason ? reason : "cannot load plugin");
            }
#endif
            // The system loader may return the same image for separate paths
            // (including hard links). Hold one reference until process exit.
            auto& r = registry();
            auto [image, first] = [&] {
                std::lock_guard lock(r.mutex);
                auto [it, fresh] = r.images.try_emplace(handle);
                return std::pair{&it->second, fresh};
            }();
#ifdef NEXUS_PROTOCOL_WINDOWS
            if (!first) FreeLibrary(handle);
            std::call_once(image->once, [&] { image->result = inspect(
                reinterpret_cast<nx_protocol_entry>(GetProcAddress(handle, "nexus_protocol"))); });
#else
            if (!first) dlclose(handle);
            std::call_once(image->once, [&] { image->result = inspect(
                reinterpret_cast<nx_protocol_entry>(dlsym(handle, "nexus_protocol"))); });
#endif
            return image->result;
#else
            return std::unexpected("dynamic protocol modules unavailable on this target");
#endif
        }

        // Pin each configured path before resolving symlinks. Map nodes
        // never move. No registry lock spans a loader or module callback.
        auto file_descriptor(Path const& path) -> ModuleDescriptor {
            auto& r = registry();
            auto* slot = [&] {
                std::lock_guard lock(r.mutex);
                return &r.files[path];
            }();
            std::call_once(slot->once, [&] {
                std::error_code ec;
                auto key = std::filesystem::canonical(path, ec);
                if (ec) {
                    auto const utf8 = path.u8string();
                    slot->result = std::unexpected(std::string(utf8.begin(), utf8.end()) + ": " + ec.message());
                } else slot->result = open_library(key);
            });
            return slot->result;
        }

        auto resolve_installed(std::string_view name, bindings::Module const* entry) -> ModuleDescriptor {
            if (entry && entry->builtin) return inspect(entry->builtin);
            if (!entry) if (auto* api = registered(name)) return api;
#ifdef MCPP_FEATURE_PROTOCOL_MODULES
            auto path = locate(std::string(name));
            if (path.empty()) return std::unexpected("cannot locate executable for protocol module");
            return file_descriptor(path);
#else
            return std::unexpected("unknown built-in plugin: " + std::string(name));
#endif
        }

        auto bind_installed(std::string_view name, bindings::Module const* entry) -> ModuleDescriptor {
            auto loaded = resolve_installed(name, entry);
            if (!loaded) return std::unexpected(binding_error(name, loaded.error()));
            auto* api = *loaded;
            if (name != api->name)
                return std::unexpected(binding_error(name, "unexpected identity " + std::string(api->name)));
            return api;
        }

        // Pin the installation decision as well as the resolved file. An
        // atomic package upgrade can replace a symlink, but must not change
        // either a failed or a successful binding in a running process.
        auto installed(std::string_view name, bindings::Module const* entry) -> ModuleDescriptor {
            // Every packaged name has a permanent slot, even for a DSO.
            // Only runtime registrations and undeclared dependencies need
            // the extensible registry. Never take its lock during callbacks.
            if (entry) {
                std::call_once(entry->once, [&] { entry->result = bind_installed(name, entry); });
                return entry->result;
            }
            auto& r = registry();
            auto* slot = [&] {
                std::lock_guard lock(r.mutex);
                auto it = r.packaged.find(name);
                if (it == r.packaged.end()) it = r.packaged.try_emplace(std::string(name)).first;
                return &it->second;
            }();
            std::call_once(slot->once, [&] { slot->result = bind_installed(name, entry); });
            return slot->result;
        }
        auto installed(std::string_view name) -> ModuleDescriptor {
            return installed(name, bindings::find(name));
        }

        auto check_dependencies(Api root) -> std::expected<void,std::string> {
            struct Frame { Api api; std::size_t next = 0; };
            std::vector<Frame> stack{{root}};
            std::map<std::string_view, Api, std::less<>> seen{{root->name, nullptr}};
            while (!stack.empty()) {
                auto& f = stack.back();
                if (f.next == f.api->requirement_count) {
                    seen[f.api->name] = f.api;
                    if (f.api != root) set_status(f.api->name, Load::loaded);
                    stack.pop_back();
                    continue;
                }
                auto const& edge = f.api->requires_modules[f.next++];
                auto [it, fresh] = seen.try_emplace(edge.name, nullptr);
                if (!fresh && !it->second)
                    return std::unexpected("protocol dependency cycle at " + std::string(edge.name));
                auto dep = fresh ? installed(edge.name) : ModuleDescriptor(it->second);
                if (!dep || ((*dep)->capabilities & edge.capabilities) != edge.capabilities) {
                    if (!dep) set_status(edge.name, Load::failed);
                    return std::unexpected(std::string(f.api->name) + " requires " + edge.name + ": " +
                        (dep ? "missing protocol capability" : dep.error()));
                }
                if (fresh) stack.push_back({*dep});
            }
            return {};
        }

        // Walk an entire graph under just the root's once flag. Visiting
        // another vertex uses only its descriptor, never its graph flag.
        // Concurrent checks of A -> B -> A therefore cannot wait on each other.
        auto dependencies(Api root) -> ModuleDescriptor {
            if (!root->requirement_count) return root;
            // A sole dependency with no children needs neither a traversal
            // stack nor a graph cache. Its descriptor is already pinned.
            if (root->requirement_count == 1) {
                auto const& edge = *root->requires_modules;
                if (std::string_view(root->name) == edge.name)
                    return std::unexpected("protocol dependency cycle at " + std::string(edge.name));
                auto leaf = installed(edge.name);
                if (leaf && !(*leaf)->requirement_count &&
                    ((*leaf)->capabilities & edge.capabilities) == edge.capabilities) {
                    set_status(edge.name, Load::loaded);
                    return root;
                }
            }
            auto& r = registry();
            auto* slot = [&] {
                std::lock_guard lock(r.mutex);
                return &r.graphs[root];
            }();
            std::call_once(slot->once, [&] {
                auto ok = check_dependencies(root);
                if (ok) slot->result = root;
                else slot->result = std::unexpected(std::move(ok.error()));
            });
            return slot->result;
        }

        auto select_protocol(Api root, std::string_view selector) -> ModuleDescriptor {
            if (!root->select_protocol) return std::unexpected("plugin does not support named protocols");
            auto& r = registry();
            auto* slot = [&] {
                std::lock_guard lock(r.mutex);
                auto& entries = r.protocols[root];
                auto it = entries.find(selector);
                if (it == entries.end()) it = entries.try_emplace(std::string(selector)).first;
                return &it->second;
            }();
            std::call_once(slot->once, [&] {
                try {
                    auto* selected = root->select_protocol(selector.data(), selector.size());
                    if (!selected) slot->result = std::unexpected("unknown plugin protocol: " + std::string(selector));
                    else if (auto error = contract::invalid(selected); !error.empty())
                        slot->result = std::unexpected("invalid selected protocol descriptor: " + std::string(error));
                    else if (selector != selected->name) slot->result = std::unexpected("unexpected selected protocol name");
                    else slot->result = selected;
                } catch (...) { slot->result = std::unexpected("protocol selector threw an exception"); }
            });
            return slot->result;
        }

        auto select_entry(ModuleDescriptor api, std::string_view selector, std::uint32_t required) -> ModuleDescriptor {
            if (!api) return api;
            auto* root = *api;
            if (!selector.empty()) {
                api = select_protocol(root, selector);
                if (!api) return api;
            }
            if (((*api)->capabilities & required) != required)
                return std::unexpected("unsupported plugin role or transport");
            if (root != *api) {
                if (auto ok = dependencies(root); !ok) return ok;
            }
            return dependencies(*api);
        }

        auto select_installed(std::string_view name, bindings::Module const* entry,
                              std::string_view protocol, std::uint32_t required) -> ModuleDescriptor {
            auto result = select_entry(installed(name, entry), protocol, required);
            set_status(name, result ? Load::loaded : Load::failed, entry);
            return result;
        }
    }

    auto module_dependency(Api self, char const* name, std::uint32_t required) noexcept -> Api {
        if (!self || !required || !nx_protocol_name_valid(name)) return nullptr;
        try {
            auto const requested = std::string_view(name);
            for (auto const& edge : std::span(self->requires_modules, self->requirement_count)) {
                if (requested != edge.name) continue;
                if ((edge.capabilities & required) != required) return nullptr;
                auto dep = installed(requested);
                return dep && ((*dep)->capabilities & required) == required ? *dep : nullptr;
            }
        } catch (...) {
            // No exception may cross a module boundary.
        }
        return nullptr;
    }

    auto register_module(Api api) -> bool {
        // Every selected package owns its name, including unloaded DSOs.
        if (!contract::invalid(api).empty() || bindings::find(api->name)) return false;
        auto& r = registry();
        std::lock_guard lock(r.mutex);
        return !r.packaged.contains(api->name) && r.statics.emplace(api->name, api).second;
    }

    auto module_status(std::string_view name) -> std::string_view {
#ifdef MCPP_FEATURE_PROTOCOL_MODULES
        if (auto* entry = bindings::find(name)) {
            auto state = entry->status.load(std::memory_order_relaxed);
            if (state != Load::unknown) return state == Load::loaded ? "loaded" : "failed";
        } else {
            auto& r = registry();
            std::lock_guard lock(r.mutex);
            auto it = r.status.find(name);
            if (it != r.status.end()) return it->second == Load::loaded ? "loaded" : "failed";
            if (r.statics.contains(name)) return "builtin";
        }
        auto path = locate(std::string(name));
        if (path.empty()) return "unknown";
        std::error_code ec;
        auto status = std::filesystem::status(path, ec);
        if (status.type() == std::filesystem::file_type::not_found) return "missing";
        return std::filesystem::is_regular_file(status) ? "present" : "unknown";
#else
        return "builtin";
#endif
    }
    auto module_descriptor(std::string_view name, std::uint32_t required, std::string_view protocol) -> ModuleDescriptor {
        if (!protocol.empty() && !nx_protocol_id_valid(protocol.data(), protocol.size()))
            return std::unexpected("invalid plugin protocol name");
        if (!nx_protocol_id_valid(name.data(), name.size()))
            return std::unexpected("invalid installed protocol name");
        return select_installed(name, bindings::find(name), protocol, required);
    }
    auto plugin_descriptor(std::string const& library, std::string_view protocol, std::uint32_t required) -> ModuleDescriptor {
        if (!protocol.empty() && !nx_protocol_id_valid(protocol.data(), protocol.size()))
            return std::unexpected("invalid plugin protocol name");
        if (library.starts_with("builtin:")) {
            auto name = std::string_view(library).substr(8);
            auto* entry = bindings::find(name);
            if (entry || registered(name)) return select_installed(name, entry, protocol, required);
            return std::unexpected("unknown built-in plugin: " + std::string(name));
        }
#if defined(NEXUS_PROTOCOL_PLUGINS) || defined(NEXUS_PROTOCOL_WINDOWS)
        if (library.contains('\0')) return std::unexpected("plugin needs an absolute path");
#ifdef NEXUS_PROTOCOL_WINDOWS
        auto const path = native_path(library);
#else
        Path const path(library);
#endif
        if (!path.is_absolute())
            return std::unexpected("plugin needs an absolute path");
        return select_entry(file_descriptor(path), protocol, required);
#else
        return std::unexpected("external protocol plugins unavailable on this target");
#endif
    }
}
