module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_http_channel.h>
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_packet_stream.h>
export module plugin.vless;
import std;
import plugin.vless.wire;
import plugin.vless.http;
import plugin.vless.options;
import plugin.vless.session;
import plugin.vless.association;

namespace nexus::vless {
    auto configure(nx_key_services_v1 const* services, std::uint32_t role, std::uint32_t mode,
                   nx_options_v1 const* options, void* batch, nx_key_view const*, std::size_t count) noexcept -> void* try {
        if (!nx_key_services_valid(services) || !nx_options_valid(options) || count ||
            (role != NX_INBOUND && role != NX_OUTBOUND) || (mode && mode != NX_PACKET_STREAM)) return nullptr;
        auto profile = std::make_unique<Profile>(*services, role == NX_INBOUND, role == NX_INBOUND || mode == NX_PACKET_STREAM);
        if (!profile->load(*options, static_cast<Batch*>(batch))) return nullptr;
        return profile.release();
    } catch (...) { return nullptr; }

    constexpr nx_resource_v1 batch{
        NX_RESOURCE_ABI, sizeof(nx_resource_v1), NX_RESOURCE_BATCH,
        []() noexcept -> void* { try { return new Batch(); } catch (...) { return nullptr; } },
        [](void* p) noexcept { delete static_cast<Batch*>(p); }
    };

    constexpr nx_keyed_v2 keyed{
        .version = NX_KEYED_ABI, .size = sizeof(nx_keyed_v2), .modes = NX_PACKET_STREAM, .configure = configure
    };
    constexpr nx_transport_v1 transport{
        NX_TRANSPORT_ABI, sizeof(nx_transport_v1),
        [](void const* configuration, std::uint32_t role, nx_destination const* target, std::uint64_t) noexcept -> void* {
            if (!configuration) return nullptr;
            auto const& profile = *static_cast<Profile const*>(configuration);
            if (role != (profile.inbound ? NX_INBOUND : NX_OUTBOUND) || bool(target) == profile.inbound) return nullptr;
            try { return new Session(profile); } catch (...) { return nullptr; }
        },
        [](void* session) { delete static_cast<Session*>(session); },
        nullptr, nullptr
    };
    constexpr nx_stream_constraints_v1 constraints{
        NX_STREAM_CONSTRAINTS_ABI, sizeof(nx_stream_constraints_v1),
        [](void const* profile) { return static_cast<Profile const*>(profile)->requirements; },
        [](void const* profile) noexcept -> std::uint32_t {
            auto const& cfg = *static_cast<Profile const*>(profile);
            if (!cfg.encryption) return 320;
            auto size = cfg.encryption->bytes + 16 + 18 + 1232 + cfg.encryption->padding.front().maximum;
            return static_cast<std::uint32_t>(std::clamp<std::size_t>(size, 4096, 65536));
        },
        [](void const* session) noexcept { return static_cast<Session const*>(session)->direct(); }
    };
    constexpr auto packets = xudp::Association::table([](void const* configuration, void const* session) {
        return session ? static_cast<Session const*>(session)->packet_mode() :
                         static_cast<Profile const*>(configuration)->packet_mode;
    });

    constexpr nx_extension extensions[]{
        {NX_KEYED_EXTENSION, &keyed},
        {NX_STREAM_CONSTRAINTS_EXTENSION, &constraints},
        {NX_PACKET_STREAM_EXTENSION, &packets},
        {NX_HTTP_CHANNEL_EXTENSION, &channel::api}
    };
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .capabilities = NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS,
        .release = [](void* configuration) { delete static_cast<Profile*>(configuration); },
        .handshake = [](void* session, nx_destination* target, Byte* data, std::size_t size,
                        std::size_t received, std::size_t* count) noexcept -> int {
            if (!session || !target || !data || !count) return -1;
            try { return static_cast<Session*>(session)->handshake(*target, {data, size}, received, *count); }
            catch (...) { return -1; }
        },
        .encode = [](void* session, nx_io* io, int final) noexcept {
            try { return static_cast<Session*>(session)->encode(*io, final); }
            catch (...) { return -1; }
        },
        .decode = [](void* session, nx_io* io, int final) noexcept {
            try { return static_cast<Session*>(session)->decode(*io, final); }
            catch (...) { return -1; }
        },
        .principal = [](void* session, std::size_t* size) -> char const* {
            auto name = static_cast<Session const*>(session)->principal();
            *size = name.size();
            return name.data();
        },
        .result = [](void* session, int connected, Byte* output, std::size_t capacity, std::size_t* count) noexcept {
            try { return static_cast<Session*>(session)->reply(connected, {output, capacity}, *count); }
            catch (...) { return -1; }
        },
        .handshake_capacity = 320, .handshake_limit = 65536, .result_capacity = 39,
        .resource = &batch, .transport = &transport, .extensions = extensions, .extension_count = std::size(extensions),
        .name = "vless"
    };
}

NX_PLUGIN_ENTRY(vless) {
    return &nexus::vless::descriptor;
}
