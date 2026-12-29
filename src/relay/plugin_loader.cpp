module;
#include <stddef.h>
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
import containers.flat_hash_map;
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

    // Native code can retain thread-local destructors beyond the last profile.
    // Keep one loader reference per path for the process lifetime. Initialization
    // is per path, so no registry lock spans a library constructor or callback.
    static auto resolve(std::string const& path) -> std::expected<nx_protocol_v3 const*, std::string> {
        (void)path;
        nx_protocol_entry entry{};
#ifdef NEXUS_PROTOCOL_WINDOWS
        auto library = LoadLibraryExW(std::filesystem::path(path).c_str(), nullptr,
                                      LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!library) return std::unexpected("cannot load plugin: " + std::to_string(GetLastError()));
        entry = reinterpret_cast<nx_protocol_entry>(GetProcAddress(library, "nexus_protocol"));
#elif defined(NEXUS_PROTOCOL_PLUGINS)
        auto library = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (!library) {
            auto* error = dlerror();
            return std::unexpected(error ? error : "cannot load plugin");
        }
        entry = reinterpret_cast<nx_protocol_entry>(dlsym(library, "nexus_protocol"));
#endif
        if (!entry) return std::unexpected("missing nexus_protocol export");
        return entry();
    }

    static auto descriptor(std::string const& path) -> std::expected<nx_protocol_v3 const*, std::string> {
        struct Slot {
            std::once_flag once;
            std::expected<nx_protocol_v3 const*, std::string> api;
        };
        static std::mutex mu;
        static containers::FlatStringMap<std::shared_ptr<Slot>> slots;
        auto slot = [&] {
            std::lock_guard lock(mu);
            auto& cached = slots[path];
            if (!cached) cached = std::make_shared<Slot>();
            return cached;
        }();
        std::call_once(slot->once, [&] { slot->api = resolve(path); });
        if (!slot->api) {
            // A temporarily missing file can be installed before the next reload.
            std::lock_guard lock(mu);
            auto it = slots.find(path);
            if (it != slots.end() && it->second == slot) slots.erase(it);
        }
        return slot->api;
    }

    static auto load_role(config::PluginSpec const& spec, std::uint32_t role, bool udp) -> std::expected<Handle, std::string> {
        if constexpr (!config::plugins_supported) return std::unexpected("protocol plugins unavailable on this target");
        if (spec.library.contains('\0') || !std::filesystem::path(spec.library).is_absolute())
            return std::unexpected("plugin needs an absolute path");
        auto loaded = descriptor(spec.library);
        if (!loaded) return std::unexpected(std::move(loaded.error()));
        auto api = *loaded;
        if (!api || api->version != NX_PROTOCOL_ABI || api->size < offsetof(nx_protocol_v3, handshake_capacity) ||
            !api->configure || !api->release)
            return std::unexpected("invalid protocol plugin ABI");
        if (role == NX_ENDPOINT) {
            auto ep = api->endpoint;
            if (!ep || ep->version != NX_ENDPOINT_ABI || ep->size < sizeof(nx_endpoint_v2) || !ep->network || !ep->failed || !ep->bind_worker || !ep->unbind_worker || !ep->send || !ep->receive_batch)
                return std::unexpected("invalid endpoint plugin ABI");
        } else if (!api->open || !api->close || !api->handshake ||
                   ((api->capabilities & NX_DECODE_IN_PLACE) && !api->decode)) {
            return std::unexpected("invalid stream plugin ABI");
        }
        if (!(api->capabilities & role) || (udp && !(api->capabilities & NX_DATAGRAMS)))
            return std::unexpected("unsupported plugin role or transport");
        auto handshake = api->size >= offsetof(nx_protocol_v3, result_capacity) ? api->handshake_capacity : 0u;
        auto result = api->size >= offsetof(nx_protocol_v3, result_capacity) + sizeof(api->result_capacity) ? api->result_capacity : 0u;
        if (handshake > 65536 || result > 65536) return std::unexpected("invalid plugin buffer capacity");
        auto cfg = api->configure(&services, role, spec.options.data(), spec.options.size());
        if (!cfg) return std::unexpected("plugin rejected configuration");
        std::unique_ptr<void, decltype(api->release)> guard(cfg, api->release);
        auto profile = std::make_shared<Profile>(api, cfg, handshake ? handshake : 65536u, result ? result : 65536u);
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
