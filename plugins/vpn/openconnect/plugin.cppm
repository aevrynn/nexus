module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_ip.h>

export module plugin.openconnect;
import std;
import plugin.openconnect.config;
import plugin.openconnect.worker;

namespace openconnect {
    auto create(void* config, nx_ip_host_v1 const* host, std::uint64_t generation) -> void* {
        if (!config || !host || host->version != NX_IP_HOST_ABI || host->size < sizeof(*host) ||
            !host->publish || !host->emit_ip || !host->wake || !host->fail || !(host->flags & NX_IP_HAS_TLS) ||
            (host->flags & NX_IP_SERVER) || ((host->flags & NX_IP_HAS_CLIENT_CERT) && !host->client_cert_sha256))
            return nullptr;
        auto const* io = host->io;
        if (!io || io->version != NX_IP_IO_ABI || io->size < sizeof(*io) || !io->dial ||
            !io->read || !io->write || !io->schedule || !io->cancel || !io->close) return nullptr;
        auto const& profile = *static_cast<Profile const*>(config);
        if ((host->flags & NX_IP_DETOUR) && profile.dtls && !profile.fallback) return nullptr;
        return new Worker(profile, *host, generation);
    }

    auto poll(void* worker, std::uint64_t now_ns, std::uint64_t, std::uint64_t* next_ns) -> int {
        constexpr std::uint64_t scale = 1'000'000;
        std::uint64_t next{};
        auto const status = static_cast<Worker*>(worker)->poll(now_ns / scale, next);
        constexpr auto infinity = std::numeric_limits<std::uint64_t>::max();
        *next_ns = next > infinity / scale ? infinity : next * scale;
        return status;
    }

    auto send(void* worker, std::uint64_t revision, nx_ip_packet const* packets,
              std::size_t count, std::uint64_t now_ns) -> int {
        if ((!packets && count) || count > std::numeric_limits<int>::max()) return -1;
        return static_cast<Worker*>(worker)->send(revision, {packets, count}, now_ns / 1'000'000);
    }

    constexpr nx_ip_port_v1 port{
        .version = NX_IP_PORT_ABI, .size = sizeof(nx_ip_port_v1),
        .prepare = prepare,
        .create = create,
        .stop = [](void* worker) { static_cast<Worker*>(worker)->stop(); },
        .destroy = [](void* worker) { delete static_cast<Worker*>(worker); },
        .send_ip = send,
        .poll = poll,
    };
    constexpr nx_extension extension{NX_IP_EXTENSION, &port};
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4), .capabilities = NX_ENDPOINT | NX_KDL_OPTIONS,
        .release = [](void* configuration) { delete static_cast<Profile*>(configuration); },
        .extensions = &extension, .extension_count = 1, .name = "openconnect",
    };
}

NX_PLUGIN_ENTRY(openconnect) {
    return &openconnect::descriptor;
}
