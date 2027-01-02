#ifndef NEXUS_PROTOCOL_MULTIPLEX_H
#define NEXUS_PROTOCOL_MULTIPLEX_H

#include "protocol_plugin.h"
#include "protocol_options.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NX_MULTIPLEX_EXTENSION "nexus.multiplex"
#define NX_MULTIPLEX_ABI 1u
#define NX_MULTIPLEX_TLS 1u
#define NX_MULTIPLEX_UOT 2u
#define NX_MULTIPLEX_SERIAL_DIAL 4u
#define NX_MULTIPLEX_READY 1u
#define NX_MULTIPLEX_AVAILABLE 2u
#define NX_MULTIPLEX_RECEIVING 4u
#define NX_MULTIPLEX_ACCEPT 8u
#define NX_MULTIPLEX_DATA 16u
#define NX_MULTIPLEX_EXHAUSTED 32u
#define NX_MULTIPLEX_NO_USER SIZE_MAX
#define NX_MULTIPLEX_RETRY 1
#define NX_MULTIPLEX_RETIRE 2
#define NX_MULTIPLEX_OPEN 1u
#define NX_MULTIPLEX_CARRIER 2u

/* A pool belongs to one configuration, dial policy, worker and network
   generation. Zero max_sessions means unbounded. SERIAL_DIAL coalesces
   concurrent physical dials. A session can have many independent streams. */
typedef struct nx_multiplex_policy {
    size_t max_sessions, min_idle, max_streams;
    uint32_t idle_timeout_ms, check_interval_ms, open_timeout_ms, write_timeout_ms;
    uint32_t channel_timeout_ms; /* read or write, 0 uses the caller deadline */
} nx_multiplex_policy;

/* poll runs on startup, after progress and at wake_ms. Time is absolute on
   host.monotonic_ms, UINT64_MAX disarms the timer. Borrowed wire bytes are
   immutable through commit or destroy, including intervening reads/ticks.
   At most one write is outstanding. Repeat polls expose the same bytes.
   committed is the greatest fully sent ticket (initially 0). The identity
   is an index in options.passwords or NO_USER. READY marks a completed
   connection handshake, AVAILABLE admits new outgoing streams, RECEIVING
   requests a larger read buffer and ACCEPT signals a queued remote stream.
   DATA marks ordinary payload writes that use transport backpressure.
   EXHAUSTED retires the connection after its last lease is released. */
typedef struct nx_multiplex_state {
    const uint8_t *wire;
    size_t length;
    uint64_t committed, wake_ms;
    size_t principal;
    uint32_t flags;
} nx_multiplex_state;

typedef struct nx_multiplex_attempt {
    uint32_t operation;
    uint8_t retry, reused, opened, usable, failed;
} nx_multiplex_attempt;

/* Optional direct delivery into a waiting child read. The host guarantees
   exclusive writable storage from attach until detach (attach with NULL).
   Append through filled only. Never retain the reader after detach. */
typedef struct nx_multiplex_reader {
    uint8_t *data;
    size_t capacity, filled;
} nx_multiplex_reader;

/* Callbacks run on the owning executor. No callback may block, reenter the
   relay or throw. Except for an attached reader, input and output buffers
   supplied by the host are borrowed only during one call. The module owns
   all state. Release children, destroy sessions, destroy the worker, then
   release the configuration through the root descriptor.
   Negative results fail the operation. For poll, feed and commit this is
   terminal for the physical connection. No successful prefix is replayed. */
typedef struct nx_multiplex_v1 {
    uint32_t version, size, requirements;
    void *(*prepare)(const nx_host_v1 *, uint32_t role, const nx_options_v1 *, nx_multiplex_policy *);
    void *(*worker)(const void *configuration);
    void (*destroy_worker)(void *worker);
    void *(*create)(void *worker);
    void (*destroy)(void *session);
    int (*poll)(void *session, uint64_t now_ms, nx_multiplex_state *);
    /* NX_READY consumes the whole span, NX_MORE consumes a nonempty prefix.
       NX_WAIT retains the unconsumed suffix in the host until queue space
       or a write completion. The consumed prefix is exclusively writable.
       No pointer into input survives this call. */
    int (*feed)(void *session, uint8_t *input, size_t length, size_t *used);
    /* Called once after a successful complete wire write. Failed writes
       cancel the connection and drain its outstanding I/O before destroy. */
    int (*commit)(void *session);
    /* Return NX_READY on success, NX_WAIT to retry after progress. open
       starts with id=0. It may assign an ID and wait for confirmation.
       A pending ID is released on cancellation. Retry never duplicates it.
       Output operations return a monotonically increasing ticket, or zero
       when no flush is required. The host waits for committed >= ticket
       unless flushed below defines a per-stream fence. */
    int (*open)(void *session, const nx_destination *, uint64_t deadline_ms,
                uint64_t *id, uint64_t *ticket);
    int (*accept)(void *session, uint64_t *id);
    int (*target)(void *session, uint64_t id, nx_destination *);
    int (*result)(void *session, uint64_t id, int connected, uint64_t *ticket);
    int (*read)(void *session, uint64_t id, uint8_t *output, size_t capacity, size_t *written);
    /* NX_READY consumes a nonzero prefix. NX_WAIT consumes nothing. */
    int (*write)(void *session, uint64_t id, const uint8_t *input, size_t length,
                 size_t *used, uint64_t *ticket);
    int (*finish)(void *session, uint64_t id, uint64_t *ticket);
    /* Cancel stops just this stream. Release follows after its I/O drains.
       closed is nonzero on terminal peer closure or rejection. */
    void (*cancel)(void *session, uint64_t id);
    void (*release)(void *session, uint64_t id);
    int (*closed)(const void *session, uint64_t id);
    int (*attach)(void *session, uint64_t id, nx_multiplex_reader *reader); /* optional */
    /* Only before application data, never on cancellation or timeout.
       0 stops, RETRY skips this carrier, RETIRE also retires a bad carrier. */
    int (*retry)(const void *configuration, const nx_multiplex_attempt *);
    /* Optional per-stream completion fence. When present a ticket is opaque
       to the driver. NX_READY completes, NX_WAIT waits, and a negative result aborts. */
    int (*flushed)(const void *session, uint64_t ticket);
} nx_multiplex_v1;

NX_SDK_INLINE const nx_multiplex_v1 *nx_protocol_multiplex(const nx_protocol_v4 *api) {
    return (const nx_multiplex_v1 *)nx_protocol_extension(api, NX_MULTIPLEX_EXTENSION, NX_MULTIPLEX_ABI);
}

NX_SDK_INLINE int nx_multiplex_valid(const nx_multiplex_v1 *m, uint32_t role) {
    return m && m->version == NX_MULTIPLEX_ABI && m->size >= offsetof(nx_multiplex_v1, flushed) &&
        !(m->requirements & ~(NX_MULTIPLEX_TLS | NX_MULTIPLEX_UOT | NX_MULTIPLEX_SERIAL_DIAL)) &&
        m->worker && m->destroy_worker && m->create && m->destroy &&
        m->poll && m->feed && m->commit && m->read && m->write && m->finish &&
        m->cancel && m->release && m->closed &&
        ((role == NX_INBOUND && m->accept && m->target && m->result) ||
         (role == NX_OUTBOUND && m->open && m->retry));
}

NX_SDK_INLINE int nx_multiplex_has_flush(const nx_multiplex_v1 *m) {
    return m && m->size >= offsetof(nx_multiplex_v1, flushed) + sizeof(m->flushed) && m->flushed != NULL;
}

NX_SDK_INLINE int nx_multiplex_policy_valid(const nx_multiplex_policy *p) {
    return p && (!p->max_sessions || p->max_sessions >= p->min_idle) &&
        p->idle_timeout_ms && p->idle_timeout_ms <= 86400000u &&
        p->check_interval_ms && p->check_interval_ms <= 86400000u &&
        p->open_timeout_ms && p->write_timeout_ms;
}

#ifdef __cplusplus
}
#endif
#endif
