#ifndef NEXUS_PROTOCOL_LISTENER_H
#define NEXUS_PROTOCOL_LISTENER_H
#include "protocol_keyed.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Credential directories and connectionless listeners. Configuration and
   stream handles come from the keyed and transport factories respectively.
   All callbacks are synchronous. Storage and contexts are borrowed for one
   call. The module owns its directory snapshots and packet associations. */
#define NX_LISTENER_EXTENSION "nexus.listener"
#define NX_LISTENER_ABI 1u
#define NX_PACKET_LISTENER_ABI 1u
#define NX_PACKET_NO_SLOT UINT32_MAX

typedef struct nx_listener_user {
    const char *name;
    size_t length;
    nx_key_view key;
    uint64_t token;
} nx_listener_user;

/* A route is a hint only. Its token selects a credential owner. Pass the
   entire result unchanged to receive with the original wire packet. Never
   account traffic or admit a principal before successful authentication. */
typedef struct nx_packet_route {
    uint64_t token;
    uint8_t scratch[32];
} nx_packet_route;

typedef struct nx_packet_peer {
    uint8_t family, address[16]; /* 4 or 6. Zero the remaining bytes. */
    uint16_t port;              /* host order */
    size_t ingress;             /* host-local reply path */
} nx_packet_peer;
typedef struct nx_packet_time {
    int64_t monotonic_ns;
    uint64_t wall_seconds;
} nx_packet_time;
typedef struct nx_packet_scope {
    nx_packet_peer peer;
    uint64_t listener; /* listener generation */
    uint64_t account;  /* stable opaque host budget identifier, zero if absent */
    int allow_new;
    void *context;
    /* Optional. Called once for a new flow after authentication. Return
       zero to admit. The host owns the lease and rolls it back on failure. */
    int (*admit)(void *context, uint32_t slot);
} nx_packet_scope;
typedef struct nx_packet_request {
    uint64_t flow, generation;
    uint32_t slot; /* host lease index, reused after retirement or expiry */
    int fresh;
    nx_key_view address, payload; /* views into the plaintext output */
} nx_packet_request;
typedef struct nx_packet_reply {
    nx_packet_peer peer;
    uint64_t generation;
} nx_packet_reply;
typedef struct nx_packet_expired {
    uint64_t flow;
    uint32_t slot;
    int owned;
} nx_packet_expired;

/* NX_READY accepts a datagram. NX_PACKET_RETRY permits another generation
   or credential to try the unchanged input. All other statuses consume it.
   NX_PACKET_DROP is a packet-local rejection, including oversized replies. */
#define NX_PACKET_RETRY 2
#define NX_PACKET_DUPLICATE 3
#define NX_PACKET_TOO_OLD 4
#define NX_PACKET_FULL 5
#define NX_PACKET_REJECTED 6
#define NX_PACKET_MISSING 7
#define NX_PACKET_CONFLICT 8
#define NX_PACKET_INVALID_PEER 9
#define NX_PACKET_CLOCK (-2)
#define NX_PACKET_EXHAUSTED (-3)
#define NX_PACKET_RANDOM (-4)

typedef struct nx_packet_listener_v1 {
    uint32_t version, size;
    uint32_t framing, overhead; /* address encoding and maximum reply expansion */
    /* One serialized state per credential across generations. Open copies
       the credential from a single-key inbound configuration. Only the key
       services remain borrowed through destroy. Zero capacity is unbounded. */
    void *(*open)(const void *configuration, size_t capacity);
    void (*destroy)(void *state);
    /* Only necessary for a listener with a directory. */
    int (*select)(const void *configuration, nx_key_view packet, nx_packet_route *route);
    /* Plaintext capacity >= packet.size, disjoint from packet. Pass NULL
       route for a listener without a directory. Empty payloads are valid. */
    int (*receive)(void *state, nx_packet_time now, const nx_packet_scope *scope,
                   const nx_packet_route *route, nx_key_view packet,
                   nx_buffer *plaintext, nx_packet_request *request);
    /* Write into a disjoint buffer with min(65535, payload.size+overhead)
       bytes available. Use only after authorizing the reply source. */
    int (*reply)(void *state, nx_packet_time now, uint64_t listener, uint64_t flow,
                 const nx_packet_peer *source, nx_key_view payload,
                 nx_buffer *wire, nx_packet_reply *reply);
    size_t (*count)(const void *state);
    int (*active)(const void *state, uint64_t listener);
    int (*peer)(const void *state, uint64_t flow, nx_packet_peer *peer);
    /* A NULL listener matches all generations. current and retire return a
       lease slot or NX_PACKET_NO_SLOT. Retirement retains replay history.
       Walk retire_next with cursor initially zero and no other mutations. */
    uint32_t (*current)(const void *state, uint64_t flow, uint64_t generation, const uint64_t *listener);
    uint32_t (*retire)(void *state, uint64_t flow, uint64_t generation,
                       const uint64_t *listener, int64_t monotonic_ns);
    uint32_t (*retire_next)(void *state, uint64_t listener, int64_t monotonic_ns, uint64_t *cursor);
    /* A NULL output only counts. A short output returns NX_PACKET_FULL
       without erasing anything. Release each returned lease if still held.
       Only owned flows have a relay in this listener generation. When
       no listener remains, pass NULL for a final sweep. If no flows
       remain, both sides may release empty storage and restart lease
       slots at zero. Flow generations and replay clocks must survive. */
    int (*expire)(void *state, nx_packet_time now, const uint64_t *listener,
                  nx_packet_expired *out, size_t capacity, size_t *count);
} nx_packet_listener_v1;

typedef struct nx_listener_v1 {
    uint32_t version, size;
    /* Key width for a directory entry. Zero disables user directories. */
    size_t (*key_bytes)(const void *configuration);
    /* Install the static directory before accepting traffic. An overlay
       replaces only the dynamic users and may run alongside stream opens.
       An empty overlay still enables multi-user authentication. Static
       entries take precedence. Failed updates preserve the old snapshot. */
    int (*users)(void *configuration, const nx_listener_user *users, size_t count, int overlay);
    /* The host provides the token when publishing a user. Zero denotes no
       dynamic account. The normal principal callback supplies the name. */
    uint64_t (*token)(const void *session);
    const nx_packet_listener_v1 *packets;
} nx_listener_v1;

NX_SDK_INLINE const nx_listener_v1 *nx_protocol_listener(const nx_protocol_v4 *api) {
    return (const nx_listener_v1 *)nx_protocol_extension(api, NX_LISTENER_EXTENSION, NX_LISTENER_ABI);
}
NX_SDK_INLINE int nx_packet_listener_valid(const nx_packet_listener_v1 *p) {
    return p && p->version == NX_PACKET_LISTENER_ABI && p->size >= sizeof(*p) &&
        !(p->framing & ~NX_SOCKS_ADDRESS) && p->overhead <= 65535 &&
        p->open && p->destroy && p->select && p->receive && p->reply && p->count &&
        p->active && p->peer && p->current && p->retire && p->retire_next && p->expire;
}
NX_SDK_INLINE int nx_listener_valid(const nx_listener_v1 *p) {
    return p && p->version == NX_LISTENER_ABI && p->size >= sizeof(*p) && p->key_bytes && p->users && p->token &&
        (!p->packets || nx_packet_listener_valid(p->packets));
}

#ifdef __cplusplus
}
#endif
#endif
