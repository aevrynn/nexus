#ifndef NEXUS_PROTOCOL_QUIC_TUNNEL_H
#define NEXUS_PROTOCOL_QUIC_TUNNEL_H
#include "protocol_ip.h"
#include "protocol_quic_profile.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NX_QUIC_LINK_ABI 1u
#define NX_QUIC_IP_ABI 1u
#define NX_QUIC_IP_EXTENSION "nexus.quic-ip"

/* Optional attachment of packet links to logical streams. All callbacks
   use the owning connection's port.context. Successful bind transfers a
   borrow of the host until unbind. Generation is unique per connection
   and revision is monotonic within a generation. No recursive dispatch.
   Both callbacks are synchronous and run on the owning worker. */
typedef struct nx_quic_link_v1 {
    uint32_t version, size;
    const nx_ip_host_v1 *(*bind)(void *context, int64_t stream, uint64_t generation);
    void (*unbind)(void *context, int64_t stream, uint64_t generation);
} nx_quic_link_v1;

/* Each callback takes the connection created by nx_quic_application_v1.
   open starts a local link. For an inbound link, the module initiates
   bind after authenticating a request. Packets are submitted only for
   accepted snapshots. Return the accepted prefix, zero on backpressure
   or a stale revision, NX_QUIC_DENIED when the first packet is rejected
   by policy, NX_QUIC_ERROR on failure. withdraw closes admission
   and queues any protocol-specific revocations before graceful drain. */
typedef struct nx_quic_ip_v1 {
    uint32_t version, size;
    int (*open)(void *connection, int64_t *stream);
    int (*send_ip)(void *connection, int64_t stream, uint64_t generation, uint64_t revision,
                   const nx_ip_packet *packets, size_t count);
    int (*withdraw)(void *connection);
} nx_quic_ip_v1;

NX_SDK_INLINE int nx_quic_ip_valid(const nx_quic_ip_v1 *api) {
    return api && api->version == NX_QUIC_IP_ABI && api->size >= sizeof(*api) &&
        api->open && api->send_ip && api->withdraw;
}

#ifdef __cplusplus
}
#endif
#endif
