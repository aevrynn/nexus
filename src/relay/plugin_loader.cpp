module;
#ifdef NEXUS_PROTOCOL_WINDOWS
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(NEXUS_PROTOCOL_PLUGINS)
#include <dlfcn.h>
#endif
#include "../../include/nexus/protocol_plugin.h"
module relay.plugin;
import std;
import config;
import platform.linux_random;

namespace relay::plugin {
    static constexpr nx_host_v1 services{
        NX_HOST_ABI, sizeof(nx_host_v1),
        []() noexcept -> std::uint64_t {
            using namespace std::chrono;
            return static_cast<std::uint64_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
        },
        [](std::uint8_t* out, std::size_t length) noexcept -> int {
            if (!length) return 0;
            if (!out) return -1;
            return platform::secure_random(std::as_writable_bytes(std::span(out, length))) ? 0 : -1;
        },
    };

    static auto load_role(config::PluginSpec const& spec, std::uint32_t role, bool udp) -> std::expected<Handle, std::string> {
        if constexpr (!config::plugins_supported) return std::unexpected("protocol plugins unavailable on this target");
        if (spec.library.contains('\0') || !std::filesystem::path(spec.library).is_absolute())
            return std::unexpected("plugin needs an absolute path");
        nx_protocol_entry entry{};
        std::shared_ptr<void> owner;
#ifdef NEXUS_PROTOCOL_WINDOWS
        auto library = LoadLibraryExW(std::filesystem::path(spec.library).c_str(), nullptr,
                                      LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!library) return std::unexpected("cannot load plugin: " + std::to_string(GetLastError()));
        owner = std::shared_ptr<void>(library, [](HMODULE h) { FreeLibrary(h); });
        entry = reinterpret_cast<nx_protocol_entry>(GetProcAddress(library, "nexus_protocol"));
#elif defined(NEXUS_PROTOCOL_PLUGINS)
        auto library = dlopen(spec.library.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (!library) {
            auto* error = dlerror();
            return std::unexpected(error ? error : "cannot load plugin");
        }
        owner = std::shared_ptr<void>(library, [](void* h) { dlclose(h); });
        entry = reinterpret_cast<nx_protocol_entry>(dlsym(library, "nexus_protocol"));
#endif
        if (!entry) return std::unexpected("missing nexus_protocol export");
        auto api = entry();
        if (!api || api->version != NX_PROTOCOL_ABI || api->size < sizeof(nx_protocol_v3) ||
            !api->configure || !api->release)
            return std::unexpected("invalid protocol plugin ABI");
        if (role == NX_ENDPOINT) {
            auto ep = api->endpoint;
            if (!ep || ep->size < sizeof(nx_endpoint_v2) || ep->version != NX_ENDPOINT_ABI || !ep->network || !ep->failed || !ep->bind_worker || !ep->unbind_worker || !ep->send || !ep->receive_batch)
                return std::unexpected("invalid endpoint plugin ABI");
        } else if (!api->open || !api->close || !api->handshake) {
            return std::unexpected("invalid stream plugin ABI");
        }
        if (!(api->capabilities & role) || (udp && !(api->capabilities & NX_DATAGRAMS)))
            return std::unexpected("unsupported plugin role or transport");
        auto cfg = api->configure(&services, role, spec.options.data(), spec.options.size());
        if (!cfg) return std::unexpected("plugin rejected configuration");
        std::unique_ptr<void, decltype(api->release)> guard(cfg, api->release);
        auto profile = std::make_shared<Profile>(api, cfg, owner);
        guard.release();
        return profile;
    }
    auto load(config::PluginSpec const& spec, bool inbound, bool udp) -> std::expected<Handle, std::string> {
        return load_role(spec, inbound ? NX_INBOUND : NX_OUTBOUND, udp);
    }
    auto load_endpoint(config::PluginSpec const& spec) -> std::expected<Handle, std::string> {
        return load_role(spec, NX_ENDPOINT, false);
    }
}
