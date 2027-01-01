#ifndef NEXUS_PROTOCOL_IP_LISTENER_H
#define NEXUS_PROTOCOL_IP_LISTENER_H
#include "protocol_ip.h"

#ifdef __cplusplus
extern "C" {
#endif
#define NX_IP_LISTENER_EXTENSION "nexus.ip.listener"
#define NX_IP_LISTENER_HOST_EXTENSION "nexus.ip.listener.host"
#define NX_IP_LISTENER_ABI 1u
#define NX_IP_LISTENER_HOST_ABI 1u
/* Prepare and worker flags. Absence selects datagram transport. */
#define NX_IP_LISTENER_STREAM 256u

/* Server mode of an IP port. Stream IDs are allocated by the host for
   each accepted connection, never reused while the connection is live.
   Stream zero identifies a datagram and requires a remote address.
   The module demultiplexes the wire protocol and owns all peer leases.
   Stream events and datagrams are serialized on the port's executor. */
typedef struct nx_ip_link {
    uint64_t stream;
    nx_socket_address remote;
} nx_ip_link;

#define NX_IP_JOINED 1u
#define NX_IP_DEPARTED 2u
#define NX_IP_REKEYED 4u
#define NX_IP_TOKEN_USED 8u
#define NX_IP_CERT_VERIFIED 16u
#define NX_IP_PEER_EXIT 32u
#define NX_IP_INVALID_SOURCE 64u

/* Send flags. Control packets pass zero. */
#define NX_IP_SEND_DATA 1u
#define NX_IP_SEND_ROUTED 2u
/* Delivery stages, combined when there is no local peer route. */
#define NX_IP_DELIVER_LOCAL 1u
#define NX_IP_DELIVER_FALLBACK 2u

/* A peer ID identifies a live session in notifications and control calls.
   It may be reused. Queued IP packets must carry the full lease revision
   from resolve instead of the shorter peer ID. */
typedef struct nx_ip_identity {
    uint32_t peer_id, events, cipher, key_id;
    nx_option_text principal, certificate_name;
} nx_ip_identity;

/* Session-local replies are valid only during delivery. No input or output
   view may survive the call. A host can consume locally before peer routing
   and also provide a fallback (for example, a TUN device) for misses. */
typedef int (*nx_ip_reply)(void *session, const nx_ip_packet *reply);
typedef struct nx_ip_listener_host_v1 {
    uint32_t version, size;
    /* 1 transmitted or queued, 0 full, negative on failure. */
    int (*send)(void *context, const nx_ip_link *link, const uint8_t *wire, size_t size,
                uint32_t flags);
    /* Stop reading. Flush accepted bytes with a bounded deadline. */
    void (*drain)(void *context, uint64_t stream);
    void (*observe)(void *context, const nx_ip_identity *identity);
    /* 1 consumed, 0 continue peer routing, negative on failure. Local
       delivery runs first and skips fallback if a consumer handled it. */
    int (*deliver)(void *context, uint32_t peer_id, const nx_ip_packet *packet,
                   uint32_t stages, nx_ip_reply reply, void *session);
} nx_ip_listener_host_v1;

typedef struct nx_ip_listener_v1 {
    uint32_t version, size;
    /* Zero on success. An unsuccessful accept takes no ownership. */
    int (*accept)(void *worker, uint64_t stream, uint64_t now_ns);
    /* Report the next absolute deadline, or UINT64_MAX if unchanged.
       A negative result retires the stream or drops the datagram. */
    int (*receive)(void *worker, const nx_ip_link *link, const uint8_t *data,
                   size_t size, uint64_t now_ns, uint64_t *next_ns);
    void (*disconnected)(void *worker, uint64_t stream);
    /* Thread-safe bounded snapshot for a TUN batch. Zero marks a miss.
       Send to the returned revision via port.send_ip on the worker.
       Stale revisions must never reach a reallocated address. */
    void (*resolve)(void *worker, const nx_ip_packet *batch, size_t count, uint64_t *revisions);
    int (*rekey)(void *worker, uint32_t peer_id, uint64_t now_ns);
    /* Returns immutable local gateway addresses borrowed from configuration.
       One prefix per active address family, for local forwarding and TUN. */
    size_t (*addresses)(const void *configuration, const nx_ip_prefix **out);
} nx_ip_listener_v1;

NX_SDK_INLINE const nx_ip_listener_v1 *nx_protocol_ip_listener(const nx_protocol_v4 *api) {
    return (const nx_ip_listener_v1 *)nx_protocol_extension(api, NX_IP_LISTENER_EXTENSION, NX_IP_LISTENER_ABI);
}
NX_SDK_INLINE int nx_ip_listener_valid(const nx_ip_listener_v1 *l) {
    return l && l->version == NX_IP_LISTENER_ABI && l->size >= sizeof(*l) &&
        l->accept && l->receive && l->disconnected && l->resolve && l->rekey && l->addresses;
}

#ifdef __cplusplus
}
#endif
#endif
