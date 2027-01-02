module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_http_datagram.h>
#include <nexus/protocol_quic_tunnel.h>
export module plugin.masque;
import std;
import plugin.masque.config;
import plugin.masque.connection;
import plugin.masque.http_datagram;

namespace plugin::masque {
    auto connection(void* state) noexcept -> Connection& { return *static_cast<Connection*>(state); }

    auto open(void const* state, std::uint32_t role, nx_quic_port_v1 const* port, std::uint64_t) noexcept -> void* {
        if (!state || !port || port->version != NX_QUIC_PORT_ABI || port->size < sizeof(*port) ||
            !port->headers || !port->reset || !port->datagram_limit || !port->datagram || !port->write_record)
            return nullptr;
        auto const& cfg = *static_cast<Config const*>(state);
        auto* forward = port->forward;
        if (role != cfg.role || !forward || forward->version != NX_QUIC_FORWARD_ABI ||
            forward->size < sizeof(*forward)) return nullptr;
        if (!cfg.server && (!port->open || !forward->ready)) return nullptr;
        if ((!cfg.ip || !cfg.allow.empty()) && (!forward->deliver ||
            (cfg.server && (!forward->route_udp || !forward->close_udp)))) return nullptr;
        if (cfg.ip) {
            auto* link = port->link;
            if (!link || link->version != NX_QUIC_LINK_ABI || link->size < sizeof(*link) ||
                !link->bind || !link->unbind) return nullptr;
        }
        return new Connection(cfg, *port);
    }

    constexpr nx_quic_application_v1 application{
        .version = NX_QUIC_APPLICATION_ABI, .size = sizeof(nx_quic_application_v1),
        .create = open,
        .destroy = [](void* state) noexcept { delete static_cast<Connection*>(state); },
        .signal = [](void* state, std::uint32_t event, std::uint64_t, std::uint64_t) noexcept -> int {
            if (event == NX_QUIC_STOPPING) connection(state).stop();
            return NX_QUIC_OK;
        },
        .headers = [](void* state, nx_quic_stream* stream, nx_h3_field const* fields, std::size_t count,
                      std::uint32_t flags) noexcept -> int {
            if (!stream || (count && !fields)) return NX_QUIC_ERROR;
            return connection(state).headers(*stream, {fields, count}, flags);
        },
        .data = [](void* state, nx_quic_stream* stream, std::uint64_t, nx_quic_bytes bytes,
                   std::uint32_t flags, std::size_t* credit) noexcept -> int {
            if (!credit || !stream || (bytes.size && !bytes.data)) return NX_QUIC_ERROR;
            *credit = bytes.size;
            return connection(state).data(*stream, {bytes.data, bytes.size}, flags & NX_QUIC_END);
        },
        .stream_event = [](void* state, nx_quic_stream* stream, std::uint32_t kind,
                           std::uint64_t, std::uint64_t) noexcept -> int {
            if (!stream) return NX_QUIC_ERROR;
            return connection(state).stream_event(*stream, kind);
        },
        .datagram = [](void* state, std::int64_t stream, nx_quic_bytes bytes, std::uint64_t) noexcept -> int {
            if (bytes.size && !bytes.data) return NX_QUIC_ERROR;
            return connection(state).datagram(stream, {bytes.data, bytes.size});
        }
    };

    constexpr nx_quic_tunnel_v1 tunnel{
        .version = NX_QUIC_TUNNEL_ABI, .size = sizeof(nx_quic_tunnel_v1),
        .open_outbound = [](void* state, nx_destination const* target, std::int64_t* stream, nx_quic_flow* flow,
                            std::uint32_t* flags, std::uint64_t) noexcept -> int {
            if (!target || !stream || !flow || !flags) return NX_QUIC_ERROR;
            *flags = NX_QUIC_FIXED_PEER;
            return connection(state).open(target, *stream, flow);
        },
        .send = [](void* state, nx_quic_flow flow, nx_destination const*, nx_quic_bytes data,
                   std::uint64_t) noexcept -> int {
            if (data.size && !data.data) return NX_QUIC_ERROR;
            return connection(state).send(flow, {data.data, data.size});
        },
        .close_udp = [](void* state, nx_quic_flow flow) noexcept { connection(state).close(flow); },
        .allow_peer = [](void* state, nx_quic_flow flow, nx_socket_address const* peer) noexcept -> int {
            return peer && connection(state).allow(flow, *peer);
        },
        .upstream_ready = [](void* state, nx_quic_flow flow, int status) noexcept -> int {
            return connection(state).resolved(flow, status);
        }
    };

    constexpr nx_quic_ip_v1 ip{
        .version = NX_QUIC_IP_ABI, .size = sizeof(nx_quic_ip_v1),
        .open = [](void* state, std::int64_t* stream) noexcept -> int {
            if (!stream) return NX_QUIC_ERROR;
            return connection(state).open(nullptr, *stream, nullptr);
        },
        .send_ip = [](void* state, std::int64_t stream, std::uint64_t generation, std::uint64_t revision,
                      nx_ip_packet const* packets, std::size_t count) noexcept -> int {
            if ((!packets && count) || count > std::numeric_limits<int>::max()) return NX_QUIC_ERROR;
            return connection(state).send_ip(stream, generation, revision, {packets, count});
        },
        .withdraw = [](void* state) noexcept -> int { return connection(state).withdraw(); }
    };

    enum class Kind { proxy, client, server };

    template<Kind kind>
    auto configure(nx_host_v1 const* host, std::uint32_t role, nx_options_v1 const* options,
                   nx_quic_settings* settings) noexcept -> void* {
        if constexpr (kind == Kind::proxy) {
            if (role != NX_INBOUND && role != NX_OUTBOUND) return nullptr;
        } else if (role != NX_ENDPOINT) return nullptr;
        return prepare(host, role, kind == Kind::server || role == NX_INBOUND, options, settings);
    }

    auto select(char const* name, std::size_t size) noexcept -> nx_protocol_v4 const*;

    template<Kind kind>
    auto descriptor() noexcept -> nx_protocol_v4 const* {
        static constexpr nx_quic_profile_v1 profile{
            .version = NX_QUIC_PROFILE_ABI, .size = sizeof(nx_quic_profile_v1), .prepare = configure<kind>
        };
        static constexpr nx_extension extensions[]{
            {NX_QUIC_PROFILE_EXTENSION, &profile}, {NX_QUIC_APPLICATION_EXTENSION, &application},
            {NX_QUIC_TUNNEL_EXTENSION, &tunnel}, {NX_QUIC_IP_EXTENSION, &ip},
            {NX_HTTP_DATAGRAM_EXTENSION, &http_datagrams}
        };
        static constexpr nx_protocol_v4 api{
            .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
            .capabilities = NX_DATAGRAMS | (kind == Kind::proxy ? NX_INBOUND | NX_OUTBOUND : NX_ENDPOINT),
            .release = [](void* state) noexcept { delete static_cast<Config*>(state); },
            .select_protocol = kind == Kind::proxy ? select : nullptr,
            .extensions = extensions, .extension_count = std::size(extensions),
            .name = kind == Kind::proxy ? "masque" : kind == Kind::client ? "masque-client" : "masque-server"
        };
        return &api;
    }

    auto select(char const* name, std::size_t size) noexcept -> nx_protocol_v4 const* {
        if (!name) return nullptr;
        std::string_view id(name, size);
        if (id == "masque-client") return descriptor<Kind::client>();
        if (id == "masque-server") return descriptor<Kind::server>();
        return id == "masque" ? descriptor<Kind::proxy>() : nullptr;
    }
}

NX_PLUGIN_ENTRY(masque) {
    return plugin::masque::descriptor<plugin::masque::Kind::proxy>();
}
