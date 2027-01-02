// Verify the public table layout once, before following any dependency or
// invoking a factory. Carrier policies and options are checked at binding.
module;
#include "../../include/nexus/protocol_admission.h"
#include "../../include/nexus/protocol_control.h"
#include "../../include/nexus/protocol_control_http.h"
#include "../../include/nexus/protocol_endpoint.h"
#include "../../include/nexus/protocol_datagram_transform.h"
#include "../../include/nexus/protocol_stream_transform.h"
#include "../../include/nexus/protocol_tls_auth.h"
#include "../../include/nexus/protocol_multiplex_transport.h"
#include "../../include/nexus/protocol_http_channel.h"
#include "../../include/nexus/protocol_http_datagram.h"
#include "../../include/nexus/protocol_http_record.h"
#include "../../include/nexus/protocol_http_upgrade.h"
#include "../../include/nexus/protocol_websocket.h"
#include "../../include/nexus/protocol_websocket_upgrade.h"
#include "../../include/nexus/protocol_ip_listener.h"
#include "../../include/nexus/protocol_listener.h"
#include "../../include/nexus/protocol_mesh.h"
#include "../../include/nexus/protocol_multiplex.h"
#include "../../include/nexus/protocol_packet_stream.h"
#include "../../include/nexus/protocol_pool.h"
#include "../../include/nexus/protocol_proxy_request.h"
#include "../../include/nexus/protocol_quic_tunnel.h"
#include "../../include/nexus/protocol_secure_stream.h"
#include "../../include/nexus/protocol_services.h"
export module relay.module_contract;
import std;

namespace relay::contract {
    using Api = nx_protocol_v4 const*;
    using Error = std::string_view;

    auto quic(Api api) noexcept -> bool {
        auto* app = static_cast<nx_quic_application_v1 const*>(
            nx_protocol_extension(api, NX_QUIC_APPLICATION_EXTENSION, NX_QUIC_APPLICATION_ABI));
        auto* profile = static_cast<nx_quic_profile_v1 const*>(
            nx_protocol_extension(api, NX_QUIC_PROFILE_EXTENSION, NX_QUIC_PROFILE_ABI));
        auto* tunnel = static_cast<nx_quic_tunnel_v1 const*>(
            nx_protocol_extension(api, NX_QUIC_TUNNEL_EXTENSION, NX_QUIC_TUNNEL_ABI));
        if (!api->release || !nx_quic_application_valid(app) || !nx_quic_profile_valid(profile, tunnel)) return false;
        if ((api->capabilities & NX_OUTBOUND) && !tunnel->open_outbound) return false;
        auto* ip = static_cast<nx_quic_ip_v1 const*>(
            nx_protocol_extension(api, NX_QUIC_IP_EXTENSION, NX_QUIC_IP_ABI));
        return !ip || nx_quic_ip_valid(ip);
    }

    auto endpoint(Api api, bool application) noexcept -> bool {
        auto* port = nx_protocol_ip(api);
        auto* control = nx_protocol_endpoint_control(api);
        if (application) return !port && !control;
        if (!api->release) return false;
        auto* listener = nx_protocol_ip_listener(api);
        auto* mesh = nx_protocol_mesh(api);
        if (control)
            return !listener && !mesh && nx_endpoint_control_valid(control) && nx_protocol_configure(api) &&
                   nx_ip_worker_valid(port) && !port->prepare && !port->udp;
        return nx_ip_port_valid(port) && (!listener || nx_ip_listener_valid(listener)) &&
               (!mesh || nx_mesh_valid(mesh));
    }

    auto service(Api api) noexcept -> bool {
        if (auto* http = nx_protocol_control_http(api))
            return nx_control_http_valid(http) && !api->service && !nx_protocol_control(api) &&
                   (!http->prepare || api->release);
        auto* s = api->service;
        if (!api->release || !s || s->version != NX_SERVICE_ABI ||
            s->size < offsetof(nx_service_v1, stop) + sizeof(s->stop) || !s->start || !s->stop) return false;
        auto* listener = nx_service_listener(s);
        auto* active = nx_service_active(s);
        if (auto* control = nx_protocol_control(api)) return !listener && !active && nx_control_valid(control);
        if (active) return !listener && nx_service_active_valid(active) && api->lifecycle &&
                           nx_configure_valid(nx_protocol_configure(api));
        return listener ? nx_service_listener_valid(listener) : nx_protocol_configure(api) != nullptr;
    }

    auto stream(Api api, std::uint32_t role) noexcept -> bool {
        auto* http = nx_protocol_http_stream(api);
        auto* setup = role == NX_OUTBOUND ? nx_protocol_setup(api) : nullptr;
        auto* admission = role == NX_INBOUND ? nx_protocol_admission(api) : nullptr;
        auto* request = role == NX_INBOUND ? nx_protocol_proxy_request(api) : nullptr;
        auto* keyed = nx_protocol_keyed(api);
        auto* mux = nx_protocol_multiplex(api);
        auto* exchange = nx_protocol_exchange(api);
        if (int(setup != nullptr) + int(admission != nullptr) + int(keyed != nullptr) +
            int(mux != nullptr) + int(exchange != nullptr) + int(http != nullptr) + int(request != nullptr) > 1)
            return false;
        if (!keyed && (nx_protocol_stream_pool(api) || nx_protocol_listener(api) || nx_protocol_packet_stream(api) ||
                       nx_protocol_constraints(api))) return false;
        if (http) return nx_http_stream_valid(http, role);
        if (admission) return nx_admission_valid(admission);
        if (request) return nx_proxy_request_valid(request) &&
            bool(request->datagram_headroom) == bool(api->capabilities & NX_DATAGRAMS) &&
            !api->transport && !api->handshake &&
            !api->open && !api->close && !api->stream && !api->records && !api->encode && !api->decode;
        if (!api->release) return false;
        if (setup) return nx_setup_role_valid(api, setup);
        if (mux) return nx_multiplex_valid(mux, role) && mux->prepare && !api->transport && !api->handshake &&
            !api->open && !api->close && !api->stream && !api->records && !api->encode && !api->decode;
        if (exchange) return nx_exchange_valid(exchange, role) && api->open && api->close && api->decode &&
            nx_stream_valid(api->stream) && !api->handshake && !api->transport && !api->records && !api->encode &&
            !(api->capabilities & (NX_DATAGRAMS | NX_DECODE_IN_PLACE));
        if (keyed ? !nx_keyed_valid(keyed) : !nx_protocol_configure(api)) return false;
        if (auto* t = api->transport) {
            if (!nx_transport_valid(t, role)) return false;
            if (role == NX_INBOUND && t->accept_local)
                return !keyed && (api->capabilities & NX_LOCAL_SERVICE) && api->lifecycle && !api->stream &&
                    !api->records && !api->decode && !api->encode && !api->principal && !api->result && !api->handshake;
        } else if (keyed || !api->open || !api->close) return false;
        if (!api->handshake || (api->stream && !nx_stream_valid(api->stream)) ||
            (api->records && (!nx_record_valid(api->records) || api->decode)) ||
            ((api->capabilities & NX_DECODE_IN_PLACE) && !api->decode)) return false;
        if (!keyed) return true;
        if (auto* pool = nx_protocol_stream_pool(api); pool && (!nx_stream_pool_valid(pool) ||
            !api->encode || !api->decode || api->stream || (api->capabilities & NX_DECODE_IN_PLACE))) return false;
        if (auto* listener = nx_protocol_listener(api); listener && !nx_listener_valid(listener)) return false;
        if (auto* packets = nx_protocol_packet_stream(api); packets &&
            (!(api->capabilities & NX_DATAGRAMS) || !nx_packet_stream_valid(packets))) return false;
        if (auto* limits = nx_protocol_constraints(api); limits && !nx_stream_constraints_valid(limits)) return false;
        return true;
    }

    // Unknown extension names belong to their publishers. Multiple versions
    // are allowed, but a known role cannot fall back to a different factory
    // just because its mandatory table has an unsupported version.
    auto incompatible_table(Api api) noexcept -> Error {
        struct Known { char const* name; std::uint32_t version; };
        static constexpr Known known[] = {
            {NX_CONFIGURE_EXTENSION, NX_CONFIGURE_ABI},
            {NX_SETUP_EXTENSION, NX_SETUP_ABI}, {NX_ADMISSION_EXTENSION, NX_ADMISSION_ABI},
            {NX_PROXY_REQUEST_EXTENSION, NX_PROXY_REQUEST_ABI},
            {NX_KEYED_EXTENSION, NX_KEYED_ABI}, {NX_LISTENER_EXTENSION, NX_LISTENER_ABI},
            {NX_STREAM_POOL_EXTENSION, NX_STREAM_POOL_ABI}, {NX_MULTIPLEX_EXTENSION, NX_MULTIPLEX_ABI},
            {NX_EXCHANGE_EXTENSION, NX_EXCHANGE_ABI}, {NX_CONTROL_EXTENSION, NX_CONTROL_ABI},
            {NX_CONTROL_HTTP_EXTENSION, NX_CONTROL_HTTP_ABI},
            {NX_STREAM_CONSTRAINTS_EXTENSION, NX_STREAM_CONSTRAINTS_ABI},
            {NX_PACKET_STREAM_EXTENSION, NX_PACKET_STREAM_ABI},
            {NX_PACKET_PREFACE_EXTENSION, NX_PACKET_PREFACE_ABI}, {NX_DATAGRAM_SOCKET_EXTENSION, NX_DATAGRAM_SOCKET_ABI},
            {NX_HTTP_STREAM_EXTENSION, NX_HTTP_STREAM_ABI}, {NX_HTTP_DATAGRAM_EXTENSION, NX_HTTP_DATAGRAM_ABI}, {NX_HTTP_CHANNEL_EXTENSION, NX_HTTP_CHANNEL_ABI},
            {NX_HTTP_RECORD_EXTENSION, NX_HTTP_RECORD_ABI}, {NX_HTTP_TUNNEL_EXTENSION, NX_HTTP_TUNNEL_ABI},
            {NX_HTTP_UPGRADE_EXTENSION, NX_HTTP_UPGRADE_ABI},
            {NX_WEBSOCKET_EXTENSION, NX_WEBSOCKET_ABI}, {NX_WEBSOCKET_UPGRADE_EXTENSION, NX_WEBSOCKET_UPGRADE_ABI},
            {NX_QUIC_APPLICATION_EXTENSION, NX_QUIC_APPLICATION_ABI}, {NX_QUIC_PROFILE_EXTENSION, NX_QUIC_PROFILE_ABI},
            {NX_QUIC_TUNNEL_EXTENSION, NX_QUIC_TUNNEL_ABI}, {NX_QUIC_IP_EXTENSION, NX_QUIC_IP_ABI},
            {NX_IP_EXTENSION, NX_IP_PORT_ABI}, {NX_IP_LISTENER_EXTENSION, NX_IP_LISTENER_ABI},
            {NX_ENDPOINT_CONTROL_EXTENSION, NX_ENDPOINT_CONTROL_ABI}, {NX_MESH_EXTENSION, NX_MESH_PORT_ABI}
        };
        for (auto const& ext : std::span(api->extensions, api->extension_count)) {
            for (auto const& item : known) {
                if (std::strcmp(item.name, ext.name)) continue;
                if (!nx_protocol_extension(api, item.name, item.version)) return item.name;
                break;
            }
        }
        return {};
    }

    export auto invalid(nx_protocol_v4 const* api) noexcept -> std::string_view {
        if (api && api->version == NX_PROTOCOL_ABI && api->size >= sizeof(*api) && api->reserved_configure)
            return "obsolete text configuration callback, use nexus.configure";
        if (api && api->version == NX_PROTOCOL_ABI && api->size >= sizeof(*api) &&
            (api->reserved_endpoint || api->reserved_datagram))
            return "obsolete endpoint packet tables, use nexus.ip";
        if (!nx_protocol_valid(api)) return "invalid protocol plugin ABI";
        if (auto name = incompatible_table(api); !name.empty()) return name;
        if (auto* datagrams = nx_protocol_http_datagram(api); datagrams && !nx_http_datagram_valid(datagrams))
            return "invalid HTTP datagram plugin ABI";
        if (nx_protocol_proxy_request(api) && !(api->capabilities & NX_INBOUND))
            return "proxy request requires an inbound role";
        if (auto* socket = nx_protocol_datagram_socket(api)) {
            auto* setup = nx_protocol_setup(api);
            if (!(api->capabilities & NX_DATAGRAMS) || !nx_setup_role_valid(api, setup) ||
                !setup->words || !nx_datagram_socket_valid(socket))
                return "invalid datagram socket plugin ABI";
        }
        if (auto* preface = nx_protocol_packet_preface(api); preface &&
            (!(api->capabilities & NX_DATAGRAMS) || !nx_packet_preface_valid(preface)))
            return "invalid packet stream preface ABI";
        auto* channel = nx_protocol_http_channel(api);
        auto* record = nx_protocol_http_record(api);
        auto* tunnel = nx_protocol_http_tunnel(api);
        auto* upgrade = nx_protocol_http_upgrade(api);
        auto* frames = nx_protocol_websocket(api);
        auto* ws_handshake = nx_protocol_websocket_upgrade(api);
        auto* datagram = nx_protocol_datagram_transform(api);
        auto* mux_transport = nx_protocol_multiplex_transport(api);
        auto* tls_auth = nx_protocol_tls_auth(api);
        auto* stream_transform = nx_protocol_stream_transform(api);
        if (api->capabilities & NX_TRANSPORT) {
            if (api->capabilities != NX_TRANSPORT || (!channel && !tunnel && !upgrade && !frames && !datagram && !stream_transform && !tls_auth && !mux_transport) ||
                (frames && (!nx_websocket_valid(frames) || !nx_websocket_upgrade_valid(ws_handshake))) ||
                (ws_handshake && !frames) ||
                (datagram && !nx_datagram_transform_valid(datagram)) ||
                (stream_transform && !nx_stream_transform_valid(stream_transform)) ||
                (tls_auth && !nx_tls_auth_valid(tls_auth)) ||
                (mux_transport && (!api->release || !nx_multiplex_transport_valid(mux_transport, NX_INBOUND) ||
                                   !nx_multiplex_transport_valid(mux_transport, NX_OUTBOUND))) ||
                (upgrade && !nx_http_upgrade_valid(upgrade)) ||
                (channel && !nx_http_channel_valid(channel)) || (record && !nx_http_record_valid(record)) || (tunnel && !nx_http_tunnel_valid(tunnel)) ||
                api->open || api->handshake || api->encode || api->decode || api->close ||
                api->service || api->stream || api->transport || api->records ||
                (api->release && !mux_transport) || api->resource || api->lifecycle || api->result || api->principal)
                return "invalid transport plugin ABI";
            return {};
        } else if (channel || record || tunnel || upgrade || frames || ws_handshake || datagram || stream_transform || tls_auth || mux_transport) {
            return "transport capability requires a transport descriptor";
        }
        if (auto* factory = nx_protocol_configure(api); factory && !nx_configure_valid(factory))
            return "invalid configuration factory ABI";
        auto capacity = api->handshake_capacity ? api->handshake_capacity : 65536u;
        if (capacity > 65536 || api->result_capacity > 65536 ||
            (api->handshake_limit && (api->handshake_limit < capacity || api->handshake_limit > 131072)))
            return "invalid stream buffer capacity";
        if (api->resource && !nx_protocol_resource(api, NX_RESOURCE_BATCH) &&
            !nx_protocol_resource(api, NX_RESOURCE_LISTENERS)) return "invalid configuration resource ABI";
        if (auto* l = api->lifecycle; l && (l->version != NX_RUNTIME_ABI || l->size < sizeof(*l) ||
            !l->start || !l->network_changed || !l->stop || !l->drained)) return "invalid plugin lifecycle ABI";
        bool application = nx_protocol_extension(api, NX_QUIC_PROFILE_EXTENSION, NX_QUIC_PROFILE_ABI) ||
                           nx_protocol_extension(api, NX_QUIC_APPLICATION_EXTENSION, NX_QUIC_APPLICATION_ABI);
        if (application && (!quic(api) || nx_protocol_http_stream(api) || nx_protocol_keyed(api) ||
            nx_protocol_exchange(api) || nx_protocol_multiplex(api) || nx_protocol_setup(api) ||
            nx_protocol_admission(api) || nx_protocol_proxy_request(api) || api->transport || api->handshake))
            return "invalid QUIC application ABI";
        if ((api->capabilities & NX_ENDPOINT) ? !endpoint(api, application) : nx_protocol_endpoint_control(api) != nullptr)
            return "invalid endpoint plugin ABI";
        if ((api->capabilities & NX_SERVICE) ? !service(api) : nx_protocol_control_http(api) != nullptr)
            return "invalid service plugin ABI";
        if (!application) {
            if ((api->capabilities & NX_INBOUND) && !stream(api, NX_INBOUND)) return "invalid inbound plugin ABI";
            if ((api->capabilities & NX_OUTBOUND) && !stream(api, NX_OUTBOUND)) return "invalid outbound plugin ABI";
        }
        return {};
    }
}
