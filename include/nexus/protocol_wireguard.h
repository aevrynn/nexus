#ifndef NEXUS_PROTOCOL_WIREGUARD_H
#define NEXUS_PROTOCOL_WIREGUARD_H
#include <stddef.h>
#include <stdint.h>
#include "protocol_inline.h"
#include "protocol_udp_batch.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Optional dependency for mesh plugins. Resolve once during configuration.
   A port is owned by this module and serialized by its caller. The caller
   owns UDP, relay and route policy. No socket or task crosses this interface.
   All byte views are synchronous. Times are monotonic nanoseconds, except
   unix_ns which is a UTC timestamp. Values must fit in INT64_MAX. */
#define NX_WIREGUARD_EXTENSION "nexus.wireguard.port"
#define NX_WIREGUARD_PORT_ABI 2u
#define NX_WG_PACKET_BYTES 2048u
struct nx_host_v1;
typedef struct nx_wg_port nx_wg_port;
typedef struct nx_wg_handle {
    uint16_t slot;
    uint64_t generation;
} nx_wg_handle;
typedef struct nx_wg_prefix {
    uint8_t family, address[16], bits;
} nx_wg_prefix;
typedef struct nx_wg_peer {
    uint8_t public_key[32];
    const nx_wg_prefix *allowed;
    size_t count;
    const nx_socket_address *endpoint; /* NULL for relay only */
    uint16_t mtu;
    uint8_t relay_only;
} nx_wg_peer;
typedef struct nx_wg_delivery {
    nx_wg_handle peer;
    uint64_t policy_epoch;
    size_t size;
    uint8_t bytes[NX_WG_PACKET_BYTES];
} nx_wg_delivery;
typedef struct nx_wg_progress {
    uint64_t next_poll;
    size_t received, processed, sent, business_packets;
    uint8_t read_paused, write_blocked;
} nx_wg_progress;

/* All callbacks are required and run on the calling thread. The context
   remains valid until destroy. Allows and receive_auxiliary return 1 for
   yes, 0 for no. Only send_auxiliary may be called during receive_auxiliary.
   Sends return 1 for accepted, 0 for backpressure, -1 for an error.
   Receive returns 1 for a datagram (including empty), 0 on empty queue,
   -1 on fatal I/O. Report a truncated datagram with length > capacity. */
typedef struct nx_wg_callbacks {
    void *context;
    int (*allows)(void *, const nx_socket_address *);
    int (*allows_peer)(void *, nx_wg_handle, const nx_socket_address *);
    int (*allows_exit)(void *, nx_wg_handle, uint8_t family);
    int (*allows_exit_reply)(void *, nx_wg_handle, const uint8_t *, size_t, uint64_t now);
    int (*receive_auxiliary)(void *, const nx_socket_address *, const uint8_t *, size_t, uint64_t now);
    int (*send_relay)(void *, nx_wg_handle, const uint8_t *, size_t);
    int (*send_udp)(void *, const nx_socket_address *, const uint8_t *, size_t);
    int (*receive_udp)(void *, nx_socket_address *, uint8_t *, size_t capacity, size_t *length);
} nx_wg_callbacks;

/* Optional factory paired with NX_WIREGUARD_PORT_ABI on the same descriptor.
   Do not append fields to nx_wg_callbacks: create copies it by value.
   The batch table and its context are borrowed until port destruction.
   Policy, auxiliary packets and relay dispatch still use the base callbacks.
   Use the original port's operations, including destroy, for this handle. */
#define NX_WIREGUARD_BATCH_EXTENSION "nexus.wireguard.batch"
#define NX_WIREGUARD_BATCH_ABI 1u
typedef struct nx_wireguard_batch_v1 {
    uint32_t version, size;
    nx_wg_port *(*create)(const struct nx_host_v1 *, const uint8_t key[32], const nx_wg_callbacks *,
                          const nx_udp_batch_v1 *);
} nx_wireguard_batch_v1;

NX_SDK_INLINE int nx_wireguard_batch_valid(const nx_wireguard_batch_v1 *p) {
    return p && p->version == NX_WIREGUARD_BATCH_ABI && p->size >= sizeof(*p) && p->create;
}

/* All int results return 1 on success, 0 otherwise, except enqueue_ip.
   A generation of zero denotes no peer. create copies key and callbacks.
   The host services remain valid through destroy. open follows successful
   bind by the caller. The port never closes the underlying UDP socket. */
typedef struct nx_wireguard_port_v1 {
    uint32_t version, size;
    nx_wg_port *(*create)(const struct nx_host_v1 *, const uint8_t key[32], const nx_wg_callbacks *);
    void (*destroy)(nx_wg_port *);
    int (*open)(nx_wg_port *, const nx_socket_address *local, uint64_t now);
    int (*send_auxiliary)(nx_wg_port *, const nx_socket_address *, const uint8_t *, size_t);
    int (*poll)(nx_wg_port *, uint64_t now, uint64_t unix_ns, nx_wg_progress *);
    nx_wg_handle (*add_peer)(nx_wg_port *, const nx_wg_peer *);
    int (*erase_peer)(nx_wg_port *, nx_wg_handle);
    int (*change_peer_path)(nx_wg_port *, nx_wg_handle, const nx_socket_address *, int relay);
    int (*assign_route)(nx_wg_port *, nx_wg_handle, const nx_wg_prefix *);
    nx_wg_handle (*route_peer)(const nx_wg_port *, uint8_t family, const uint8_t *, size_t);
    /* 1 accepted, 0 backpressure, -1 dropped. NULL exit uses normal routing. */
    int (*enqueue_ip)(nx_wg_port *, const nx_wg_handle *exit, const uint8_t *, size_t,
                      uint64_t now, nx_wg_handle *selected);
    int (*receive_relay)(nx_wg_port *, const uint8_t sender[32], const uint8_t *, size_t, uint64_t now);
    int (*take_packet)(nx_wg_port *, nx_wg_delivery *);
    int (*valid_output)(const nx_wg_port *, const nx_wg_delivery *);
    /* Return unpadded length or zero. Source and destination are 16 bytes. */
    size_t (*inner)(const uint8_t *, size_t, uint8_t *source, uint8_t *destination);
    /* BLAKE2s-256 or HMAC-BLAKE2s over a || b. Zero-length parts may be NULL. */
    int (*digest)(uint8_t out[32], const uint8_t *a, size_t, const uint8_t *b, size_t);
    int (*hmac)(uint8_t out[32], const uint8_t *key, size_t, const uint8_t *a, size_t, const uint8_t *b, size_t);
    /* Replace packet admission without discarding the peer or its keys.
       Update assigned routes separately on the same executor turn. */
    int (*replace_allowed)(nx_wg_port *, nx_wg_handle, const nx_wg_prefix *, size_t);
    int (*remove_route)(nx_wg_port *, nx_wg_handle, const nx_wg_prefix *);
} nx_wireguard_port_v1;

NX_SDK_INLINE int nx_wireguard_valid(const nx_wireguard_port_v1 *p) {
    return p && p->version == NX_WIREGUARD_PORT_ABI && p->size >= sizeof(*p) &&
           p->create && p->destroy && p->open && p->send_auxiliary && p->poll &&
           p->add_peer && p->erase_peer && p->change_peer_path && p->assign_route &&
           p->route_peer && p->enqueue_ip && p->receive_relay && p->take_packet &&
           p->valid_output && p->inner && p->digest && p->hmac && p->replace_allowed && p->remove_route;
}
#ifdef __cplusplus
}
#endif
#endif
