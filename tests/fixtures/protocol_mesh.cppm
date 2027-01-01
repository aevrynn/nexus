// A minimal independent mesh consumer. Let the installed WireGuard
// dependency poll the worker's protected socket and echo auxiliary packets.
module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_plugin.hpp>
#include <nexus/protocol_wireguard.h>
export module fixture.mesh;
import std;

namespace fixture {
    using Byte = std::uint8_t;
    using Id = std::uint64_t;
    using Address = nx_socket_address;
    using Handle = nx_wg_handle;

    auto root() -> nx_protocol_v4 const*;

    struct Endpoint {
        nx_host_v1 const* services;
        nx_wireguard_port_v1 const& transport;
        std::uint16_t region{};
        nx_wg_port* port{};
        nx_ip_host_v1 const* host{};
        nx_mesh_host_v1 const* mesh{};
        Id generation{};
        std::atomic<bool> published{};
        bool stopped{};
        ~Endpoint() {
            if (host) std::abort();
            if (port) transport.destroy(port);
        }
    };

    auto state(void* ctx) -> Endpoint& { return *static_cast<Endpoint*>(ctx); }

    auto prepare(nx_key_services_v1 const* keys, nx_options_v1 const* config, unsigned flags) -> void* {
        if (flags || !nx_options_valid(config) || !nx_key_services_valid(keys) ||
            keys->host->size < sizeof(nx_host_v1) || !keys->host->dependency) return nullptr;
        auto* peer = keys->host->dependency(root(), "wireguard", NX_ENDPOINT);
        auto* api = static_cast<nx_wireguard_port_v1 const*>(
            nx_protocol_extension(peer, NX_WIREGUARD_EXTENSION, NX_WIREGUARD_PORT_ABI));
        if (!nx_wireguard_valid(api)) return nullptr;
        bool echo = false;
        std::uint16_t region = 0;
        for (auto& option : std::span(config->nodes, config->count)) {
            auto name = std::string_view(option.name.data, option.name.size);
            if (name == "hostname" || name == "mtu" || name == "ephemeral") continue;
            if (name == "identity") {
                if (region || option.property_count != 1) return nullptr;
                auto const& field = option.properties[0];
                nx_option_text credential{};
                if (std::string_view(field.name.data, field.name.size) != "private-file" ||
                    nx_options_file(config, &field.value, &credential)) return nullptr;
                // Expose only a public routing decision. Do not retain the
                // borrowed credential view after preparation returns.
                auto value = std::string_view(credential.data, credential.size);
                if (value == "fixture-blue") region = 17;
                else if (value == "fixture-gold") region = 31;
                else {
                    nx_options_error_at(config, field.name);
                    return nullptr;
                }
                continue;
            }
            if (name != "echo" || std::exchange(echo, true) || option.argument_count != 1 ||
                option.arguments[0].kind != NX_OPTION_BOOL || !option.arguments[0].boolean) {
                nx_options_error_at(config, option.name);
                return nullptr;
            }
        }
        return echo ? new Endpoint{keys->host, *api, region} : nullptr;
    }

    auto identify(void* ctx, nx_mesh_identity const* identity) -> int {
        auto& endpoint = state(ctx);
        if (endpoint.port || !identity || !identity->platform.size ||
            identity->device.size != 32 || identity->node.size != 32 || !identity->node.data) return -1;
        nx_wg_callbacks callbacks{
            .context = ctx,
            .allows = [](void*, Address const* src) -> int {
                return src->ip.family == 4 && src->ip.bytes[0] == 127;
            },
            .allows_peer = [](void*, Handle, Address const*) { return 0; },
            .allows_exit = [](void*, Handle, Byte) { return 0; },
            .allows_exit_reply = [](void*, Handle, Byte const*, std::size_t, Id) { return 0; },
            .receive_auxiliary = [](void* p, Address const* src, Byte const* bytes, std::size_t n, Id) {
                auto& ep = state(p);
                std::array<Byte, NX_WG_PACKET_BYTES> reply;
                if (n > reply.size()) std::abort();
                for (std::size_t i = 0; i < n; ++i) reply[i] = bytes[i] ^ 0xa5;
                return ep.transport.send_auxiliary(ep.port, src, reply.data(), n);
            },
            .send_relay = [](void*, Handle, Byte const*, std::size_t) { return -1; },
            .send_udp = [](void* p, Address const* dst, Byte const* data, std::size_t n) {
                auto& ep = state(p);
                nx_ip_datagram packet{*dst, data, n};
                return ep.mesh->send_udp(ep.host->context, &packet);
            },
            .receive_udp = [](void* p, Address* peer, Byte* dst, std::size_t capacity, std::size_t* size) {
                auto& ep = state(p);
                return ep.mesh->receive_udp(ep.host->context, peer, dst, capacity, size);
            },
        };
        endpoint.port = endpoint.transport.create(endpoint.services, identity->node.data, &callbacks);
        return endpoint.port ? 0 : -1;
    }

    auto create(void* ctx, nx_ip_host_v1 const* host, Id generation) -> void* {
        auto& ep = state(ctx);
        if (ep.host || !ep.port || !host || host->version != NX_IP_HOST_ABI ||
            host->size < sizeof(*host) || !host->publish || !generation || !host->extensions) return nullptr;
        for (auto& e : std::span(host->extensions, host->extension_count)) {
            if (!e.name || std::string_view(e.name) != NX_MESH_HOST_EXTENSION) continue;
            auto* api = static_cast<nx_mesh_host_v1 const*>(e.table);
            if (!api || api->version != NX_MESH_HOST_ABI || api->size < sizeof(*api) ||
                !api->local.port || !api->http || !api->send_udp || !api->receive_udp) continue;
            ep.mesh = api;
            ep.generation = generation;
            ep.host = host;
            return ctx;
        }
        return nullptr;
    }

    auto poll(void* ctx, Id now, Id wall, Id* next) -> int {
        auto& ep = state(ctx);
        if (ep.stopped) std::abort();
        if (!ep.published) {
            constexpr nx_ip_prefix local{{4, {100, 70, 4, 1}}, 32};
            nx_ip_network lease{};
            lease.revision = 1;
            lease.mtu = ep.host->mtu;
            lease.addresses = &local;
            lease.address_count = 1;
            if (!ep.transport.open(ep.port, &ep.mesh->local, now) ||
                ep.host->publish(ep.host->context, ep.generation, &lease)) return -1;
            ep.published = true;
        }
        nx_wg_progress progress{};
        if (!ep.transport.poll(ep.port, now, wall, &progress)) return -1;
        *next = progress.next_poll;
        return 0;
    }

    constexpr nx_ip_port_v1 ip{
        NX_IP_PORT_ABI, sizeof(nx_ip_port_v1), prepare, create,
        [](void* p) {
            auto& ep = state(p);
            if (std::exchange(ep.stopped, true)) std::abort();
            ep.published = false;
        },
        [](void* p) {
            auto& ep = state(p);
            if (!ep.stopped || !std::exchange(ep.host, nullptr)) std::abort();
        },
        [](void*, Id, nx_ip_packet const*, std::size_t, Id) { return -1; },
        poll, nullptr
    };

    constexpr nx_mesh_v1 mesh{
        NX_MESH_PORT_ABI, sizeof(nx_mesh_v1), identify,
        [](void*) -> std::size_t { return 1; },
        [](void*, std::size_t) { return nx_option_text{"localhost", 9}; },
        1,
        [](void*, std::size_t, Id, nx_mesh_channel* slot) { slot->deadline_ns = UINT64_MAX; return 0; },
        [](void*, nx_mesh_event*) { return NX_MESH_IDLE; },
        [](void*, Address const*, std::size_t) { return 0; },
        [](void*, std::size_t, Id, nx_ip_packet const*, std::size_t, Id) { return -1; },
        [](void*, nx_option_text, std::uint16_t, unsigned, unsigned*, nx_mesh_emit, void*) -> int {
            return NX_MESH_DNS_NO_DEFAULT;
        },
        [](void*, nx_mesh_emit, void*) {},
        [](void* p, nx_mesh_status* status, nx_mesh_emit, void*) {
            status->connected = state(p).published;
            status->region = state(p).region;
        },
        [](void*, nx_key_view) { return 0; },
        [](void*, nx_option_text, std::int64_t, std::int64_t, nx_mesh_cert_emit, void*) { return 0; },
        [](void*, nx_option_text, nx_mesh_certificate const*) { return -1; },
        [](void*, nx_option_text, nx_option_text, Id, nx_mesh_done, void*) -> int { return NX_MESH_DISCONNECTED; },
    };
    constexpr nx_requirement dependency[]{{"wireguard", NX_ENDPOINT}};
    constexpr auto short_mesh = [] { auto m = mesh; --m.size; return m; }();
    constexpr nx_extension tables[]{{NX_IP_EXTENSION, &ip}, {NX_MESH_EXTENSION, &mesh}};
    constexpr nx_extension invalid[]{{NX_IP_EXTENSION, &ip}, {NX_MESH_EXTENSION, &short_mesh}};

    constexpr auto descriptor(char const* name, nx_extension const* entries) -> nx_protocol_v4 {
        auto api = nexus::plugin::descriptor(name, NX_ENDPOINT | NX_KDL_OPTIONS);
        api.release = [](void* p) { delete static_cast<Endpoint*>(p); };
        api.extensions = entries;
        api.extension_count = std::size(tables);
        return api;
    }

    auto root() -> nx_protocol_v4 const* {
        static constexpr auto api = [] {
            auto value = descriptor("tailscale", tables);
            value.requires_modules = dependency;
            value.requirement_count = std::size(dependency);
            value.select_protocol = [](char const* name, std::size_t size) -> nx_protocol_v4 const* {
                static constexpr auto short_api = descriptor("short", invalid);
                return std::string_view(name, size) == "short" ? &short_api : nullptr;
            };
            return value;
        }();
        return &api;
    }
}

NX_PLUGIN_ENTRY(mesh) { return fixture::root(); }
