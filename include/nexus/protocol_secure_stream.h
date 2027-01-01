#ifndef NEXUS_PROTOCOL_SECURE_STREAM_H
#define NEXUS_PROTOCOL_SECURE_STREAM_H
#include "protocol_plugin.h"
#include "protocol_options.h"
#include "protocol_pool.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A stream handshake can use a verified TLS transcript or an intermediate
   backend. After the exchange, ordinary stream codecs own the original
   carrier. No TLS implementation object crosses the module boundary. */
#define NX_EXCHANGE_EXTENSION "nexus.exchange"
#define NX_EXCHANGE_ABI 1u
#define NX_EXCHANGE_CLIENT 1u
#define NX_EXCHANGE_SERVER 2u
#define NX_EXCHANGE_RELAY 1
#define NX_EXCHANGE_HANDOFF 2

typedef struct nx_exchange_peer {
    /* Text hostname or numeric literal, length 1..253. */
    char host[253];
    size_t length;
    uint16_t port;
} nx_exchange_peer;

typedef struct nx_exchange_plan {
    nx_exchange_peer backend, target;
    size_t prefix;
    uint32_t dial_timeout_ms; /* 0 retains the original handshake deadline */
} nx_exchange_plan;

typedef struct nx_exchange_frame {
    const uint8_t *data;
    size_t size;
} nx_exchange_frame;

/* Use open, close, principal, stream and decode from the descriptor.
   After handoff, decode receives one empty non-final input to drain any
   retained prefix. NX_STREAM_EOF closes only the read direction.
   Calls are serialized on the owning worker. A frame can borrow either this
   invocation's input or plugin memory. The host finishes sending/consuming
   it before another call for the same direction. Never store input pointers.
   Nonzero values other than the documented operations are errors. */
typedef struct nx_exchange_v1 {
    uint32_t version, size;
    uint32_t inbound_timeout_ms; /* 1..3600000, includes both backend dials */
    uint32_t read_capacity; /* preferred raw receive window, 1..65536 */
    /* listeners is the descriptor's shared NX_RESOURCE_LISTENERS on
       inbound, or NULL if absent. It outlives all returned configurations. */
    void *(*prepare)(const nx_host_v1 *, uint32_t role, const nx_options_v1 *, void *listeners);
    /* The host generates a ClientHello with a fresh 32-byte session ID.
       Transform the first flight and return the resulting session ID so
       the host binds its transcript to the bytes actually transmitted.
       Only the session ID and TLS record fragmentation may change. */
    int (*client_hello)(void *state, uint8_t *records, size_t length,
                        uint8_t session_id[32], nx_exchange_frame *wire);
    /* Called only after host certificate validation and TLS completion.
       Consume the entire unread wire suffix, retaining any needed bytes. */
    int (*verified)(void *state, const uint8_t *unread, size_t length);
    /* An inbound probe borrows an accumulated prefix up to the descriptor's
       handshake_capacity. NX_READ_PREFIX appends one more read. RELAY sends
       the whole prefix to backend and continues transparent forwarding.
       HANDOFF sends plan.prefix bytes to backend then starts both directions
       of the exchange with any remaining client input. */
    int (*probe)(void *state, const uint8_t *bytes, size_t length, nx_exchange_plan *plan);
    /* Called for each resolved backend endpoint before dialing. Return one
       to allow the candidate. The fixed final target is not filtered. */
    int (*allow)(const void *state, const nx_ip_address *address);
    /* Transform one nonempty prefix. On NX_READY, consumed is positive
       and output can be empty (a partial record). For the outbound, server
       frames feed the TLS verifier. For the inbound, client and server
       frames flow to the opposite stream. An empty input denotes peer EOF.
       NX_WAIT accepts server EOF without ending the client direction.
       NX_FINISH consumes all remaining client input and switches the
       inbound to the final target, retaining early bytes for decode. */
    int (*transfer)(void *state, uint32_t sender, const uint8_t *bytes, size_t length,
                    size_t *consumed, nx_exchange_frame *output);
} nx_exchange_v1;

NX_SDK_INLINE const nx_exchange_v1 *nx_protocol_exchange(const nx_protocol_v4 *api) {
    return (const nx_exchange_v1 *)nx_protocol_extension(api, NX_EXCHANGE_EXTENSION, NX_EXCHANGE_ABI);
}

NX_SDK_INLINE int nx_exchange_valid(const nx_exchange_v1 *e, uint32_t role) {
    return e && e->version == NX_EXCHANGE_ABI && e->size >= sizeof(*e) && e->prepare && e->transfer &&
           e->read_capacity && e->read_capacity <= 65536 &&
           ((role == NX_OUTBOUND && e->client_hello && e->verified) ||
            (role == NX_INBOUND && e->inbound_timeout_ms && e->inbound_timeout_ms <= 3600000 && e->probe && e->allow));
}

#ifdef __cplusplus
}
#endif
#endif
