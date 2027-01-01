module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_ip.h>
#include <nexus/protocol_ip_listener.h>
#include <nexus/protocol_tls_memory.h>
export module plugin.openvpn;
import std;
import plugin.openvpn.client;
import plugin.openvpn.server;
import plugin.openvpn.profile;

namespace ovpn {
    namespace {
        using Worker = std::variant<Client, Server>;

        auto prepare(nx_key_services_v1 const* services, nx_options_v1 const* options, std::uint32_t flags)
            noexcept -> void* {
            if (!nx_key_services_has_detached(services) || !services->host->monotonic_ms || !nx_options_valid(options))
                return nullptr;
            return configure(*services, *options, flags).release();
        }

        auto listener_host(nx_ip_host_v1 const& host) noexcept -> nx_ip_listener_host_v1 const* {
            if (!host.extensions) return nullptr;
            for (auto const& entry : std::span(host.extensions, host.extension_count)) {
                if (!entry.name || std::string_view(entry.name) != NX_IP_LISTENER_HOST_EXTENSION || !entry.table) continue;
                auto* api = static_cast<nx_ip_listener_host_v1 const*>(entry.table);
                if (api->version == NX_IP_LISTENER_HOST_ABI && api->size >= sizeof(*api) &&
                    api->send && api->drain && api->observe && api->deliver) return api;
            }
            return nullptr;
        }

        auto create(void* p, nx_ip_host_v1 const* host, std::uint64_t generation) noexcept -> void* {
            if (!p || !host || host->version != NX_IP_HOST_ABI || host->size < sizeof(*host) ||
                !nx_tls_memory_valid(host->tls) || (host->mtu && (host->mtu < 576 || host->mtu > 1500))) return nullptr;
            auto& cfg = *static_cast<Profile*>(p);
            if (cfg.server) {
                if (!(host->flags & NX_IP_SERVER)) return nullptr;
                auto* listener = listener_host(*host);
                if (!listener) return nullptr;
                return new Worker(std::in_place_type<Server>, cfg, *host, *listener);
            }
            auto* io = host->io;
            if ((host->flags & NX_IP_SERVER) || !host->publish || !host->emit_ip || !host->wake || !host->fail ||
                !io || io->version != NX_IP_IO_ABI || io->size < sizeof(*io) || !io->dial ||
                !io->read || !io->write || !io->cancel || !io->close) return nullptr;
            return new Worker(std::in_place_type<Client>, cfg, *host, generation);
        }

        auto listener(void* p) noexcept -> Server* {
            return std::get_if<Server>(static_cast<Worker*>(p));
        }

        auto stop(void* p) noexcept -> void {
            std::visit([](auto& worker) { worker.stop(); }, *static_cast<Worker*>(p));
        }

        auto poll(void* p, std::uint64_t now, std::uint64_t, std::uint64_t* next) noexcept -> int {
            if (!p || !next) return -1;
            return std::visit([&](auto& worker) { return worker.poll(now / 1000000, *next); }, *static_cast<Worker*>(p));
        }

        auto send_ip(void* p, std::uint64_t revision, nx_ip_packet const* packets, std::size_t count,
                     std::uint64_t now) noexcept -> int {
            if (!p || (!packets && count) || count > std::numeric_limits<int>::max()) return -1;
            return std::visit([&](auto& worker) {
                return worker.send(revision, {packets, count}, now / 1000000);
            }, *static_cast<Worker*>(p));
        }

        constexpr nx_ip_port_v1 port{
            NX_IP_PORT_ABI, sizeof(nx_ip_port_v1), prepare, create, stop,
            [](void* worker) noexcept { delete static_cast<Worker*>(worker); }, send_ip, poll, nullptr
        };

        constexpr nx_ip_listener_v1 server{
            NX_IP_LISTENER_ABI, sizeof(nx_ip_listener_v1),
            [](void* p, std::uint64_t stream, std::uint64_t now) noexcept -> int {
                auto* worker = listener(p);
                return worker ? worker->accept(stream, now / 1000000) : -1;
            },
            [](void* p, nx_ip_link const* link, std::uint8_t const* data, std::size_t size,
               std::uint64_t now, std::uint64_t* next) noexcept -> int {
                auto* worker = listener(p);
                if (!worker || !link || (!data && size) || !next) return -1;
                return worker->receive(*link, {data, size}, now / 1000000, *next);
            },
            [](void* p, std::uint64_t stream) noexcept {
                if (auto* worker = listener(p)) worker->disconnected(stream);
            },
            [](void* p, nx_ip_packet const* batch, std::size_t count, std::uint64_t* revisions) noexcept {
                if (auto* worker = listener(p); worker && revisions && batch) worker->resolve({batch, count}, revisions);
            },
            [](void* p, std::uint32_t peer_id, std::uint64_t now) noexcept -> int {
                auto* worker = listener(p);
                return worker ? worker->rekey(peer_id, now / 1000000) : -1;
            },
            [](void const* p, nx_ip_prefix const** out) noexcept -> std::size_t {
                auto* profile = static_cast<Profile const*>(p);
                if (!profile || !profile->server || !out) return 0;
                auto const& addresses = profile->server->gateways;
                *out = addresses.data();
                return addresses.size();
            },
        };
        constexpr nx_extension extensions[] = {{NX_IP_EXTENSION, &port}, {NX_IP_LISTENER_EXTENSION, &server}};
        constexpr nx_protocol_v4 descriptor{
            .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
            .capabilities = NX_ENDPOINT | NX_KDL_OPTIONS,
            .release = [](void* profile) noexcept { delete static_cast<Profile*>(profile); },
            .extensions = extensions, .extension_count = std::size(extensions), .name = "openvpn"
        };
    }
}

NX_PLUGIN_ENTRY(openvpn) {
    return &ovpn::descriptor;
}
