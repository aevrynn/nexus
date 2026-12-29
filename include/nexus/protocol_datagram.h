#ifndef NEXUS_PROTOCOL_DATAGRAM_H
#define NEXUS_PROTOCOL_DATAGRAM_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define NX_DATAGRAM_ABI 1u

/* One complete raw IPv4 or IPv6 packet. The host owns both the views and
   their bytes. Do not modify them or retain them after the callback. */
typedef struct nx_datagram_view {
    const uint8_t *data;
    size_t length;
} nx_datagram_view;

/* Optional extension of the NX_ENDPOINT data path. The endpoint still
   provides send for individual packets and receive_batch for ingress.
   The version and size fields describe this table, not the enclosing ABI. */
typedef struct nx_datagram_v1 {
    uint32_t version, size;
    /* Nonblocking. All packets belong to one worker and network revision.
       count is positive, length is 1..MTU. Return the accepted prefix length
       in [0,count]. Leave the rest untouched for retry. A stale revision or
       a full queue accepts zero packets. A negative result means permanent
       failure with no packets accepted. Never re-enter host packet I/O. */
    int (*send_batch)(void *configuration, uint32_t worker_id, uint64_t revision,
                      const nx_datagram_view *packets, size_t count);
} nx_datagram_v1;

#ifdef __cplusplus
}
#endif
#endif
