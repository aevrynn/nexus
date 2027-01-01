#ifndef NEXUS_PROTOCOL_IP_H
#define NEXUS_PROTOCOL_IP_H
#include "protocol_keyed.h"
#include "protocol_options.h"
#include "protocol_udp_batch.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NX_IP_EXTENSION "nexus.ip"
#define NX_IP_PORT_ABI 1u
#define NX_IP_HOST_ABI 1u
#define NX_IP_UDP_ABI 2u
#define NX_IP_IO_ABI 1u

/* One complete IP packet, no platform-specific header. The IP version
   must match family. All arrays and packet views are synchronous borrows. */
typedef struct nx_ip_packet {
    const uint8_t *data;
    size_t length;
    uint8_t family;
} nx_ip_packet;

typedef struct nx_ip_prefix {
    nx_ip_address address;
    uint8_t prefix;
} nx_ip_prefix;

/* end.family == 0 means a CIDR. Otherwise the range is inclusive, start
   through end in network order. protocol == 0 means any IP protocol. */
typedef struct nx_ip_route {
    nx_ip_prefix start;
    nx_ip_address end;
    uint8_t protocol;
} nx_ip_route;

#define NX_IP_DEFAULT_V4 1u
#define NX_IP_DEFAULT_V6 2u
#define NX_IP_DEFAULT_DNS 4u
#define NX_IP_WITHDRAWN 8u
/* A complete replacement, copied by publish(). revision starts at one and
   increases for each replacement, including withdrawals. IPv4 and IPv6
   source addresses are selected in order per family. A withdrawal removes
   DNS, routes and address leases and invalidates all earlier packets. */
typedef struct nx_ip_network {
    uint64_t revision;
    uint16_t mtu;
    uint32_t flags;
    const nx_ip_prefix *addresses;
    size_t address_count;
    const nx_ip_route *include;
    size_t include_count;
    const nx_ip_route *exclude;
    size_t exclude_count;
    const nx_socket_address *outer_peers;
    size_t outer_peer_count;
    const nx_option_text *dns_servers;
    size_t dns_server_count;
    const nx_option_text *search_domains;
    size_t search_domain_count;
} nx_ip_network;

#define NX_IP_STREAM 1u
#define NX_IP_TLS 2u
#define NX_IP_DATAGRAM 3u
/* Exactly one deferred completion on the owning worker for each nonzero
   task. Status is NX_TASK_*. For a successful dial, channel is a new handle
   and peer identifies the connected physical peer when known. Otherwise
   peer is NULL. Bytes is the completed prefix, including on cancellation.
   The caller owns read/write storage through completion. Never replay a
   completed prefix. A read receives a stream prefix or one whole datagram.
   A write sends the entire input or fails. Deadlines are absolute monotonic
   milliseconds on nx_host_v1, UINT64_MAX for no deadline. The destination
   is copied on submission. cancel and close return one on acceptance.
   A graceful stop may finish datagram writes on an existing channel
   for up to 200 ms. A retired network generation rejects all new work. */
typedef void (*nx_ip_done)(void *user, uint64_t task, uint64_t generation, int status,
                           uint64_t channel, size_t bytes, const nx_socket_address *peer);
typedef struct nx_ip_io_v1 {
    uint32_t version, size;
    uint64_t (*dial)(void *context, uint64_t generation, uint32_t kind,
                     const nx_destination *destination, uint64_t deadline_ms,
                     nx_ip_done done, void *user);
    uint64_t (*read)(void *context, uint64_t generation, uint64_t channel, uint8_t *data,
                     size_t capacity, uint64_t deadline_ms, nx_ip_done done, void *user);
    uint64_t (*write)(void *context, uint64_t generation, uint64_t channel, const uint8_t *data,
                      size_t length, uint64_t deadline_ms, nx_ip_done done, void *user);
    uint64_t (*schedule)(void *context, uint64_t generation, uint32_t delay_ms,
                         nx_ip_done done, void *user);
    int (*cancel)(void *context, uint64_t task);
    int (*close)(void *context, uint64_t channel);
    /* Optional immediate datagram send. One means sent, zero means no
       bytes committed (use write), negative means transport failure. */
    int (*try_send)(void *context, uint64_t channel, const uint8_t *data, size_t length);
} nx_ip_io_v1;

#define NX_IP_DETOUR 1u
#define NX_IP_SYSTEM 2u
#define NX_IP_SERVER 4u
#define NX_IP_HAS_TLS 8u
#define NX_IP_HAS_MEMORY_TLS 16u
#define NX_IP_HAS_CLIENT_CERT 32u
struct nx_tls_memory_v1;
/* One worker, one generation. The host and its context remain valid through
   destroy(). All calls are on that worker except wake for a configured
   endpoint identity (protocol_endpoint.h). No callback may throw or wait.
   publish returns zero on acceptance. emit_ip and send_ip return an accepted
   packet count, zero on temporary backpressure or stale revision, negative
   on fatal failure. Neither side may reenter the opposite packet callback.
   wake requests a poll on a later executor turn. fail requests shutdown.
   io may be NULL on ports carried by an existing connection. */
typedef struct nx_ip_host_v1 {
    uint32_t version, size, flags;
    void *context;
    uint64_t deadline_ms;
    int (*publish)(void *context, uint64_t generation, const nx_ip_network *network);
    int (*emit_ip)(void *context, uint64_t generation, uint64_t revision,
                   const nx_ip_packet *packets, size_t count);
    void (*wake)(void *context, uint64_t generation);
    void (*fail)(void *context, uint64_t generation);
    const nx_ip_io_v1 *io;
    const struct nx_tls_memory_v1 *tls; /* optional TLS over a framed carrier */
    uint16_t mtu; /* configured interface limit, zero for negotiated MTU */
    /* Optional immutable host capabilities. Each entry and table remains
       borrowed until destroy. Resolve during create, never per packet. */
    const nx_extension *extensions;
    size_t extension_count;
    const uint8_t *client_cert_sha256; /* 32 bytes or NULL without a credential */
} nx_ip_host_v1;

/* The host resolves destinations and binds/protects outer sockets.
   The initial peer snapshot (including failed resolutions) precedes I/O.
   Later snapshots contain the same number of entries in configuration order.
   Family zero denotes a temporarily unavailable peer. A plugin must keep
   that peer's routes isolated from other peers. Views are synchronous. */
typedef struct nx_ip_udp_v2 {
    uint32_t version, size;
    /* Borrowed immutable destinations live as long as configuration. */
    size_t (*destinations)(void *configuration, const nx_destination **out);
    int (*peers_changed)(void *worker, const nx_socket_address *peers, size_t count, uint64_t now_ns);
    int (*receive)(void *worker, const nx_ip_datagram *packets, size_t count, uint64_t now_ns);
    /* output views and payloads stay pinned until complete for those indices.
       valid returns one if the indexed packet can still be transmitted.
       Complete in order, exactly once per packet, with NX_TASK_* status.
       Return zero for success from peers_changed, receive and complete. */
    size_t (*output)(void *worker, const nx_ip_datagram **out);
    int (*valid)(void *worker, size_t index);
    int (*complete)(void *worker, size_t first, size_t count, int status, uint64_t now_ns);
    uint32_t receive_capacity; /* 1..65536 bytes for one outer datagram */
} nx_ip_udp_v2;

/* prepare runs once without network I/O. A port with nexus.endpoint-control
   uses nexus.configure instead and leaves prepare and udp NULL.
   The descriptor's release owns
   the returned configuration. flags describes the requested NX_IP_* mode.
   Begin I/O from the first poll or udp.peers_changed, never from create.
   Stop closes admission before cancelling outstanding operations. All
   accepted tasks complete before destroy. A worker belongs to one port
   (a physical tunnel or one logical IP stream), never to a C++ executor
   borrowed across libraries. poll schedules an absolute monotonic deadline
   in nanoseconds or UINT64_MAX to disarm. Return zero on success. */
typedef struct nx_ip_port_v1 {
    uint32_t version, size;
    void *(*prepare)(const nx_key_services_v1 *services, const nx_options_v1 *options, uint32_t flags);
    void *(*create)(void *configuration, const nx_ip_host_v1 *host, uint64_t generation);
    void (*stop)(void *worker);
    void (*destroy)(void *worker);
    int (*send_ip)(void *worker, uint64_t revision, const nx_ip_packet *packets,
                   size_t count, uint64_t now_ns);
    int (*poll)(void *worker, uint64_t now_ns, uint64_t unix_ns, uint64_t *next_ns);
    const nx_ip_udp_v2 *udp;
} nx_ip_port_v1;

NX_SDK_INLINE int nx_ip_worker_valid(const nx_ip_port_v1 *p) {
    return p && p->version == NX_IP_PORT_ABI && p->size >= sizeof(*p) &&
           p->create && p->stop && p->destroy && p->send_ip && p->poll;
}

NX_SDK_INLINE int nx_ip_port_valid(const nx_ip_port_v1 *p) {
    if (!nx_ip_worker_valid(p) || !p->prepare) return 0;
    const nx_ip_udp_v2 *u = p->udp;
    return !u || (u->version == NX_IP_UDP_ABI && u->size >= sizeof(*u) &&
        u->destinations && u->peers_changed && u->receive && u->output && u->valid && u->complete &&
        u->receive_capacity && u->receive_capacity <= 65536);
}

NX_SDK_INLINE const nx_ip_port_v1 *nx_protocol_ip(const nx_protocol_v4 *api) {
    return (const nx_ip_port_v1 *)nx_protocol_extension(api, NX_IP_EXTENSION, NX_IP_PORT_ABI);
}

#ifdef __cplusplus
}
#endif
#endif
