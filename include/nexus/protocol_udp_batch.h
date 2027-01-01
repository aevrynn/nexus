#ifndef NEXUS_PROTOCOL_UDP_BATCH_H
#define NEXUS_PROTOCOL_UDP_BATCH_H
#include "protocol_runtime.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct nx_ip_datagram {
    nx_socket_address peer;
    const uint8_t *data;
    size_t length;
} nx_ip_datagram;

typedef struct nx_udp_received {
    nx_socket_address peer;
    size_t length;
} nx_udp_received;

/* Optional synchronous operations on an already bound UDP socket. The
   owner supplies the context and serializes calls on its worker. Arrays
   and payloads are borrowed for one call. count is 1..NX_UDP_BATCH_MAX.
   Never wait to fill a batch. Return the accepted prefix (0 if blocked)
   or -1 on failure before any progress. Never resubmit the prefix. */
#define NX_UDP_BATCH_ABI 1u
typedef struct nx_udp_batch_v1 {
    uint32_t version, size;
    void *context;
    int (*send)(void *, const nx_ip_datagram *, size_t count);
    /* Provide count descriptors and count * stride writable bytes, with
       stride in 1..65535. Packet i starts at storage + i * stride. Empty
       datagrams count. Discard entries with length > stride (truncated
       or invalid source), which also count toward the returned prefix. */
    int (*receive)(void *, nx_udp_received *, uint8_t *storage, size_t stride, size_t count);
} nx_udp_batch_v1;

NX_SDK_INLINE int nx_udp_batch_valid(const nx_udp_batch_v1 *p) {
    return p && p->version == NX_UDP_BATCH_ABI && p->size >= sizeof(*p) && p->send && p->receive;
}

#ifdef __cplusplus
}
#endif
#endif
