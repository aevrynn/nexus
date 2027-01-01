// A tiny QUIC application on the public forwarding and datagram ports.
// The wire format contains a direction byte, a flow number and an IPv4 peer.
module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_plugin.hpp>
#include <nexus/protocol_quic_profile.h>
export module fixture.quic_application;
import std;

namespace fixture {
    using Byte = std::uint8_t;
    using Id = std::uint64_t;
    using Stream = std::int64_t;
    using Data = nx_quic_bytes;
    using Flow = nx_quic_flow;

    struct Connection {
        nx_quic_port_v1 port;
        bool server;
        bool stopped = false;
        unsigned next = 1;
    };

    auto prepare(nx_host_v1 const* host, unsigned role, nx_options_v1 const* options,
                 nx_quic_settings* settings) -> void* {
        if (!nx_host_keys(host) || !nx_options_valid(options) || options->count != 1 ||
            (role != NX_INBOUND && role != NX_OUTBOUND) || !settings) return nullptr;
        auto const& entry = options->nodes[0];
        if (std::string_view(entry.name.data, entry.name.size) != "reflect" || entry.argument_count != 1 ||
            entry.arguments[0].kind != NX_OPTION_BOOL || !entry.arguments[0].boolean) {
            nx_options_error_at(options, entry.name);
            return nullptr;
        }
        *settings = {};
        settings->flags = NX_QUIC_DATAGRAMS | NX_QUIC_STREAMS | NX_QUIC_POOL_UDP;
        settings->retry = NX_QUIC_RETRY_OFF;
        settings->retry_rate = UINT32_MAX;
        settings->handshake_ms = 3000;
        settings->idle_ms = 10000;
        settings->native_bytes = 2 * 1024 * 1024;
        settings->unauthenticated_limit = 8;
        settings->alpn = {"nx-echo", 7};
        if (role == NX_INBOUND) settings->flags |= NX_QUIC_LISTENER;
        return new unsigned(role);
    }

    auto create(void const* config, unsigned role, nx_quic_port_v1 const* port, Id now) -> void* {
        if (!config || role != *static_cast<unsigned const*>(config) || !now || !port ||
            port->version != NX_QUIC_PORT_ABI || port->size < sizeof(*port) || !port->datagram ||
            !port->forward || port->forward->version != NX_QUIC_FORWARD_ABI ||
            port->forward->size < sizeof(nx_quic_forward_v1) || !port->forward->admit ||
            !port->forward->publish || !port->forward->deliver) return nullptr;
        return new Connection{*port, role == NX_INBOUND};
    }

    auto signal(void* state, unsigned event, Id, Id value) -> int {
        auto& c = *static_cast<Connection*>(state);
        if (event == NX_QUIC_STOPPING) {
            c.stopped = true;
            return NX_QUIC_OK;
        }
        if (event != NX_QUIC_HANDSHAKE_DONE) return NX_QUIC_OK;
        auto& port = c.port;
        if (!value || (c.server && port.forward->admit(port.context, "local", 5))) return NX_QUIC_ERROR;
        return port.forward->publish(port.context, 0, 0, 0);
    }

    auto open(void* state, nx_destination const* dst, Stream*, Flow* flow, unsigned*, Id) -> int {
        auto& c = *static_cast<Connection*>(state);
        if (c.server || c.stopped || !dst || dst->network != NX_UDP || c.next > 255) return NX_QUIC_ERROR;
        *flow = {c.next++, 1};
        return NX_QUIC_OK;
    }

    auto send(void* state, Flow flow, nx_destination const* dst, Data payload, Id) -> int {
        auto& c = *static_cast<Connection*>(state);
        if (c.server || c.stopped || !dst || dst->family != 4 || !dst->port || flow.generation != 1)
            return NX_QUIC_ERROR;
        Byte prefix[]{0x8e, Byte(flow.id), dst->host[0], dst->host[1], dst->host[2], dst->host[3],
                      Byte(dst->port >> 8), Byte(dst->port)};
        return c.port.datagram(c.port.context, -1, {prefix, sizeof(prefix)}, payload);
    }

    auto receive(void* state, Stream stream, Data wire, Id) -> int {
        auto& c = *static_cast<Connection*>(state);
        if (c.stopped || stream >= 0 || wire.size < 8 || wire.data[0] != (c.server ? 0x8e : 0x71))
            return NX_QUIC_ERROR;
        auto const* b = wire.data;
        if (c.server) {
            Byte reply = 0x71;
            return c.port.datagram(c.port.context, -1, {&reply, 1}, {b + 1, wire.size - 1});
        }
        nx_destination dst{NX_UDP, 4, 4, {b[2], b[3], b[4], b[5]}, std::uint16_t(b[6] * 256 + b[7])};
        nx_quic_target target{};
        target.address = &dst;
        return c.port.forward->deliver(c.port.context, {b[1], 1}, target, {b + 8, wire.size - 8});
    }

    constexpr nx_quic_application_v1 app{
        .version = NX_QUIC_APPLICATION_ABI, .size = sizeof(nx_quic_application_v1),
        .create = create,
        .destroy = [](void* state) {
            auto* c = static_cast<Connection*>(state);
            if (!c->stopped) std::abort();
            delete c;
        },
        .signal = signal, .headers = nullptr,
        .data = [](void*, nx_quic_stream*, Id, Data, unsigned, std::size_t*) -> int { return NX_QUIC_ERROR; },
        .stream_event = [](void*, nx_quic_stream*, unsigned, Id, Id) -> int { return NX_QUIC_OK; },
        .datagram = receive, .expiry = nullptr,
    };
    constexpr auto profile = [] {
        nx_quic_profile_v1 value{};
        value.version = NX_QUIC_PROFILE_ABI;
        value.size = sizeof(value);
        value.prepare = prepare;
        return value;
    }();
    constexpr auto tunnel = [] {
        nx_quic_tunnel_v1 value{};
        value.version = NX_QUIC_TUNNEL_ABI;
        value.size = sizeof(value);
        value.open_outbound = open;
        value.route_result = [](void*, nx_quic_stream*, int) -> int { return NX_QUIC_ERROR; };
        value.send = send;
        value.close_udp = [](void*, Flow) {};
        return value;
    }();

    constexpr nx_extension tables[]{
        {NX_QUIC_APPLICATION_EXTENSION, &app}, {NX_QUIC_PROFILE_EXTENSION, &profile},
        {NX_QUIC_TUNNEL_EXTENSION, &tunnel}
    };
    constexpr auto descriptor(char const* name, nx_extension const* entries) -> nx_protocol_v4 {
        auto api = nexus::plugin::descriptor(name, NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS | NX_KDL_OPTIONS);
        api.release = [](void* p) { delete static_cast<unsigned*>(p); };
        api.extensions = entries;
        api.extension_count = std::size(tables);
        return api;
    }
    template<unsigned Index, auto const& Source>
    auto short_descriptor(char const* name) -> nx_protocol_v4 const* {
        static constexpr auto truncated = [] { auto value = Source; --value.size; return value; }();
        static constexpr auto entries = [] {
            auto copy = std::to_array(tables);
            copy[Index].table = &truncated;
            return copy;
        }();
        static const auto bad = descriptor(name, entries.data());
        return &bad;
    }

    auto select(char const* name, std::size_t length) -> nx_protocol_v4 const* {
        auto id = std::string_view(name, length);
        if (id == "short-app") return short_descriptor<0, app>("short-app");
        if (id == "short-profile") return short_descriptor<1, profile>("short-profile");
        if (id == "short-tunnel") return short_descriptor<2, tunnel>("short-tunnel");
        return nullptr;
    }
}

NX_PLUGIN_ENTRY(quic_application) {
    static constexpr auto api = [] {
        auto value = fixture::descriptor("tuic", fixture::tables);
        value.select_protocol = fixture::select;
        return value;
    }();
    return &api;
}
