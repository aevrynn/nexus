#ifndef NEXUS_PROTOCOL_MULTIPLEX_TRANSPORT_H
#define NEXUS_PROTOCOL_MULTIPLEX_TRANSPORT_H
#include "protocol_multiplex.h"
#include "protocol_http2_stream.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NX_MULTIPLEX_TRANSPORT_EXTENSION "nexus.multiplex.transport"
#define NX_MULTIPLEX_TRANSPORT_ABI 1u
#define NX_MUX_PACKET_CONNECTED 1u

typedef struct nx_multiplex_transport_v1 {
    uint32_t version, size;
    const nx_multiplex_v1 *session;
    uint32_t framing; /* NX_DATAGRAMS, NX_SOCKS_ADDRESS and NX_TRAILING_CRLF. */
    /* Outbound carrier destination. Inbound may bind multiple modules for
       the same carrier target. The configured order breaks ties. */
    int (*carrier)(nx_destination *);
    int (*match)(const nx_destination *);
    /* Inspect only the bounded initial prefix. NX_READY selects this role,
       NX_MORE waits for at least one more byte, NX_FINISH tries another role.
       The chosen role receives the original input unmodified. */
    int (*probe)(const uint8_t *, size_t);
    size_t max_probe;
    /* Applies after target() installs a destination. Packet framing follows
       the descriptor capability bits. Connected packets omit addresses. */
    uint32_t (*stream_flags)(const void *session, uint64_t id);
    /* Optional factory for transports that use the host HTTP/2 session.
       Only one of session->prepare and prepare_http2 is needed. */
    void *(*prepare_http2)(const nx_host_v1 *, const nx_http2_stream_host_v1 *, uint32_t,
                          const nx_options_v1 *, nx_multiplex_policy *);
} nx_multiplex_transport_v1;

NX_SDK_INLINE const nx_multiplex_transport_v1 *nx_protocol_multiplex_transport(const nx_protocol_v4 *api) {
    return (const nx_multiplex_transport_v1 *)nx_protocol_extension(api, NX_MULTIPLEX_TRANSPORT_EXTENSION,
                                                                   NX_MULTIPLEX_TRANSPORT_ABI);
}

NX_SDK_INLINE int nx_multiplex_transport_valid(const nx_multiplex_transport_v1 *m, uint32_t role) {
    return m && m->version == NX_MULTIPLEX_TRANSPORT_ABI && m->size >= sizeof(*m) &&
        nx_multiplex_valid(m->session, role) && (m->session->prepare || m->prepare_http2) && m->carrier && m->match && m->probe &&
        m->max_probe && m->max_probe <= 64 && m->stream_flags &&
        !(m->framing & ~(NX_DATAGRAMS | NX_SOCKS_ADDRESS | NX_TRAILING_CRLF));
}

#ifdef __cplusplus
}
#endif
#endif
