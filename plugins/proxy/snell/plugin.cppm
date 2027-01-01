module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_pool.h>
export module plugin.snell;
import std;
import plugin.snell.crypto;
import plugin.snell.config;
import plugin.snell.session;
import plugin.snell.replay;

namespace snell {
    namespace {
        auto open(void const* config, std::uint32_t role, nx_destination const* destination, std::uint64_t) noexcept -> void* {
            auto const& cfg = *static_cast<Config const*>(config);
            if (role != (cfg.server ? NX_INBOUND : NX_OUTBOUND) || cfg.server != (destination == nullptr)) return nullptr;
            return new (std::nothrow) Session(cfg);
        }

        auto policy(void const* configuration) noexcept -> nx_stream_cache_policy {
            auto const& cfg = *static_cast<Config const*>(configuration);
            // Includes envelope overhead, tag, shaped prefix and payload padding.
            auto capacity = cfg.format == Format::legacy ? 16432u : 67584u;
            if (cfg.server) return {0, 300000, capacity, 300000};
            return {cfg.reuse ? 10u : 0u, cfg.reuse ? 180000u : 0u, capacity, 300000};
        }

        constexpr nx_resource_v1 resources{
            NX_RESOURCE_ABI, sizeof(nx_resource_v1), NX_RESOURCE_LISTENERS,
            []() noexcept -> void* { try { return new Listeners; } catch (...) { return nullptr; } },
            [](void* p) { delete static_cast<Listeners*>(p); }
        };
        constexpr nx_transport_v1 transport{
            NX_TRANSPORT_ABI, sizeof(nx_transport_v1), open,
            [](void* p) { delete static_cast<Session*>(p); }, nullptr, nullptr
        };
        constexpr nx_stream_pool_v1 pool{
            NX_STREAM_POOL_ABI, sizeof(nx_stream_pool_v1), policy,
            [](void* p) -> int { return static_cast<Session*>(p)->park(); },
            [](void* p, Byte code, Byte* out, std::size_t cap, std::size_t* written) noexcept {
                try { return static_cast<Session*>(p)->reply(false, code, {out, cap}, *written); }
                catch (...) { return -1; }
            },
            [](void const* p) -> int { return static_cast<Session const*>(p)->awaiting_ack(); },
            [](void const* p, Byte* code) -> nx_option_text {
                auto message = static_cast<Session const*>(p)->remote_error(*code);
                return {message.data(), message.size()};
            }
        };
        constexpr nx_keyed_v2 keyed{
            .version = NX_KEYED_ABI,
            .size = sizeof(nx_keyed_v2),
            .modes = NX_PACKET_STREAM,
            .configure = [](nx_key_services_v1 const* services, std::uint32_t role, std::uint32_t mode,
                            nx_options_v1 const* options, void* listeners, nx_key_view const*, std::size_t count) noexcept -> void* {
                if (count) return nullptr;
                try { return configure(services, role, mode, options, listeners); }
                catch (...) { return nullptr; }
            }
        };
        constexpr nx_extension extensions[]{
            {NX_KEYED_EXTENSION, &keyed},
            {NX_STREAM_POOL_EXTENSION, &pool}
        };
        constexpr nx_protocol_v4 api{
            .version = NX_PROTOCOL_ABI,
            .size = sizeof(nx_protocol_v4),
            .capabilities = NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS | NX_LOCAL_SERVICE,
            .release = [](void* cfg) { delete static_cast<Config*>(cfg); },
            .handshake = [](void* p, nx_destination* dst, Byte* buffer, std::size_t cap,
                            std::size_t received, std::size_t* count) noexcept {
                try { return static_cast<Session*>(p)->handshake(*dst, {buffer, cap}, received, *count); }
                catch (...) { return -1; }
            },
            .encode = [](void* p, nx_io* io, int final) noexcept {
                try { return static_cast<Session*>(p)->encode(*io, final); } catch (...) { return -1; }
            },
            .decode = [](void* p, nx_io* io, int final) noexcept {
                try { return static_cast<Session*>(p)->decode(*io, final); } catch (...) { return -1; }
            },
            .principal = [](void* p, std::size_t* size) {
                auto name = static_cast<Session*>(p)->principal();
                *size = name.size();
                return name.data();
            },
            .result = [](void* p, int connected, Byte* out, std::size_t cap, std::size_t* written) noexcept {
                try { return static_cast<Session*>(p)->reply(connected, 1, {out, cap}, *written); }
                catch (...) { return -1; }
            },
            .handshake_capacity = 16384,
            .handshake_limit = 65536,
            .result_capacity = 2048,
            .resource = &resources,
            .transport = &transport,
            .extensions = extensions,
            .extension_count = std::size(extensions),
            .name = "snell"
        };
    }
}

NX_PLUGIN_ENTRY(snell) { return &snell::api; }
