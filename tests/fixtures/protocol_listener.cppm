// A server with an independent wire format. The listener owns the sockets,
// their stream identities and the final drain after the module retires a peer.
module;
#include <nexus/protocol_ip_listener.h>
#include <nexus/protocol_plugin.hpp>
#include <nexus/protocol_tls_memory.h>
export module fixture.protocol_listener;
import std;

namespace fixture {
    using Id = std::uint64_t;
    using Byte = std::uint8_t;

    struct Configuration {
        std::uint32_t flags;
        bool active = false;
        ~Configuration() { if (active) std::abort(); }
    };
    struct Worker {
        Configuration& config;
        nx_ip_host_v1 const& host;
        nx_ip_listener_host_v1 const& listener;
        std::unordered_set<Id> streams;
        bool stopped = false;
    };

    auto prepare(nx_key_services_v1 const* keys, nx_options_v1 const* options, std::uint32_t flags) -> void* {
        if (!nx_key_services_valid(keys) || !nx_options_valid(options) || options->count != 1 ||
            !(flags & NX_IP_SERVER) || (flags & ~(NX_IP_SERVER | NX_IP_HAS_MEMORY_TLS | NX_IP_LISTENER_STREAM)))
            return nullptr;
        auto const& field = options->nodes[0];
        if (std::string_view(field.name.data, field.name.size) != "echo" || field.argument_count != 1 ||
            field.arguments[0].kind != NX_OPTION_BOOL || !field.arguments[0].boolean) {
            nx_options_error_at(options, field.name);
            return nullptr;
        }
        return new Configuration{flags};
    }

    auto create(void* state, nx_ip_host_v1 const* host, Id generation) -> void* {
        auto& config = *static_cast<Configuration*>(state);
        if (!generation || !host || host->version != NX_IP_HOST_ABI || host->size < sizeof(*host) ||
            host->flags != config.flags || !host->context || !host->extensions || config.active ||
            bool(host->flags & NX_IP_HAS_MEMORY_TLS) != bool(nx_tls_memory_valid(host->tls))) return nullptr;
        for (auto const& item : std::span(host->extensions, host->extension_count)) {
            if (!item.name || std::string_view(item.name) != NX_IP_LISTENER_HOST_EXTENSION) continue;
            auto const* api = static_cast<nx_ip_listener_host_v1 const*>(item.table);
            if (!api || api->version != NX_IP_LISTENER_HOST_ABI || api->size < sizeof(*api) ||
                !api->send || !api->drain || !api->observe || !api->deliver) continue;
            config.active = true;
            return new Worker{config, *host, *api, {}};
        }
        return nullptr;
    }

    auto accept(void* worker, Id stream, Id now) -> int {
        auto& w = *static_cast<Worker*>(worker);
        if (!now || !stream || w.stopped || !(w.host.flags & NX_IP_LISTENER_STREAM) ||
            !w.streams.insert(stream).second) std::abort();
        return 0;
    }

    auto receive(void* worker, nx_ip_link const* link, Byte const* data, std::size_t n, Id now, Id* next) -> int {
        auto& w = *static_cast<Worker*>(worker);
        if (!link || !data || !n || !now || !next || w.stopped) std::abort();
        if (w.host.flags & NX_IP_LISTENER_STREAM) {
            if (!w.streams.contains(link->stream)) std::abort();
        } else if (link->stream || !link->remote.port || link->remote.ip.family != 4) std::abort();
        *next = UINT64_MAX;
        std::vector<Byte> wire(data, data + n);
        for (auto& byte : wire) byte ^= 0xa5;
        if (w.listener.send(w.host.context, link, wire.data(), n, NX_IP_SEND_DATA) != 1) return -1;
        if (link->stream && data[n - 1] == '!') w.listener.drain(w.host.context, link->stream);
        return 0;
    }

    constexpr nx_ip_listener_v1 listener{
        NX_IP_LISTENER_ABI, sizeof(nx_ip_listener_v1), accept, receive,
        [](void* worker, Id stream) {
            auto& w = *static_cast<Worker*>(worker);
            if (w.stopped || !w.streams.erase(stream)) std::abort();
        },
        [](void*, nx_ip_packet const*, std::size_t count, Id* revisions) { std::fill_n(revisions, count, 0); },
        [](void*, std::uint32_t, Id) { return -1; },
        [](void const*, nx_ip_prefix const** out) -> std::size_t {
            static constexpr nx_ip_prefix gateway{{4, {10, 70, 1, 1}}, 24};
            *out = &gateway;
            return 1;
        },
    };

    constexpr nx_ip_port_v1 port{
        NX_IP_PORT_ABI, sizeof(nx_ip_port_v1), prepare, create,
        [](void* worker) {
            auto& w = *static_cast<Worker*>(worker);
            if (!w.streams.empty() || std::exchange(w.stopped, true)) std::abort();
        },
        [](void* worker) {
            auto* w = static_cast<Worker*>(worker);
            if (!w->stopped || !std::exchange(w->config.active, false)) std::abort();
            delete w;
        },
        [](void*, Id, nx_ip_packet const*, std::size_t, Id) { return -1; },
        [](void*, Id, Id, Id* next) { *next = UINT64_MAX; return 0; },
        nullptr
    };

    constexpr nx_extension tables[]{{NX_IP_EXTENSION, &port}, {NX_IP_LISTENER_EXTENSION, &listener}};
    constexpr auto truncated = [] { auto value = listener; --value.size; return value; }();
    constexpr nx_extension invalid[]{{NX_IP_EXTENSION, &port}, {NX_IP_LISTENER_EXTENSION, &truncated}};
    constexpr auto descriptor(char const* name, nx_extension const* entries) -> nx_protocol_v4 {
        auto api = nexus::plugin::descriptor(name, NX_ENDPOINT | NX_KDL_OPTIONS);
        api.release = [](void* state) { delete static_cast<Configuration*>(state); };
        api.extensions = entries;
        api.extension_count = std::size(tables);
        return api;
    }
}

NX_PLUGIN_ENTRY(listener) {
    static constexpr auto api = [] {
        auto value = fixture::descriptor("openvpn", fixture::tables);
        value.select_protocol = [](char const* name, std::size_t length) -> nx_protocol_v4 const* {
            static constexpr auto bad = fixture::descriptor("short", fixture::invalid);
            return std::string_view(name, length) == "short" ? &bad : nullptr;
        };
        return value;
    }();
    return &api;
}
