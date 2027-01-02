#ifndef NEXUS_PROTOCOL_RUNTIME_H
#define NEXUS_PROTOCOL_RUNTIME_H
#include <stddef.h>
#include "protocol_inline.h"
#include <stdint.h>
#include "protocol_buffer.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NX_RUNTIME_ABI 1u
#define NX_TASK_OK 0
#define NX_TASK_CANCELLED 1
#define NX_TASK_STALE 2
#define NX_TASK_TIMEOUT 3
#define NX_TASK_FAILED 4
#define NX_WALL_OFFSET_MAX_MS 3600000
#define NX_WALL_OFFSET_MAX_VALID_MS 172800000u

typedef struct nx_task_scope nx_task_scope;
typedef struct nx_ip_address {
    uint8_t family; /* 4 or 6, network order, no port */
    uint8_t bytes[16];
} nx_ip_address;

/* Called exactly once for each nonzero task ID. Output is borrowed only
   during this callback and is empty for timers and unsuccessful operations.
   The generation is the one supplied when the task was accepted. */
typedef void (*nx_task_done)(void *user, uint64_t task, uint64_t generation,
                            int status, const nx_ip_address *addresses, size_t count);

typedef struct nx_socket_address {
    nx_ip_address ip;
    uint16_t port; /* host order, zero selects a free listener port */
    uint32_t scope_id;
} nx_socket_address;

#define NX_UDP_ABI 1u
#define NX_UDP_BATCH_MAX 32u
#define NX_UDP_GRO 1u

typedef struct nx_udp_packet {
    uint64_t lease;
    nx_buffer buffer;
    nx_ip_address peer;
    uint16_t port; /* host order */
    /* 0 for a single datagram. Otherwise split the payload at this stride,
       including a possibly short final datagram. */
    uint16_t segment_size;
    uint32_t scope_id; /* IPv6 interface index */
} nx_udp_packet;

/* Exactly one deferred callback per accepted task, on the owning worker.
   packets is borrowed for this callback only. count is the completed prefix,
   even on error or cancellation. For a segmented send the returned length
   is the accepted byte prefix. Never resend that prefix. All submitted leases
   become writable and releasable again before the callback. */
typedef void (*nx_udp_done)(void *user, uint64_t task, uint64_t generation,
                           int status, const nx_udp_packet *packets, size_t count);

typedef void (*nx_udp_open_done)(void *user, uint64_t task, uint64_t generation,
                                 int status, uint64_t socket_id, uint16_t local_port);
typedef struct nx_udp_v1 {
    uint32_t version, size;
    /* Scope-local direct socket, family 4 or 6. Uses host binding and port
       policy. Returns 0 on failure. Optional local_port receives the bound
       port. NX_UDP_GRO opts into coalesced receive when available. */
    uint64_t (*open)(nx_task_scope *, uint64_t generation, uint8_t family,
                     uint32_t flags, uint16_t *local_port);
    /* Closes admission and cancels both directions. Network change and
       shutdown retire all sockets automatically. */
    int (*close)(nx_task_scope *, uint64_t socket_id);
    /* borrow initializes a packet with at least capacity (1..65536) bytes of
       uninitialized storage. Release each lease once. Storage belongs to the
       scope until release or drained. Neither operation accepts a busy lease.
       Do not change lease, base or capacity. Return 1 for success, else 0. */
    int (*borrow)(nx_task_scope *, size_t capacity, nx_udp_packet *out);
    int (*release)(nx_task_scope *, uint64_t lease);
    /* One send and one receive at a time per socket. Standard runtime task
       IDs, cancellation and generation rules apply. timeout_ms > 0. Descriptors
       are copied, payloads are pinned (do not access until completion). Submit
       1..NX_UDP_BATCH_MAX distinct leases. A send may mix plain datagrams
       and segmented payloads (up to 64 segments each) in wire order. Only
       the last completed payload can be partial. Receive fills the space
       after offset, returns ready packets without waiting to fill the batch,
       and fails on truncation. Use 65536 bytes for GRO. */
    uint64_t (*send)(nx_task_scope *, uint64_t generation, uint64_t socket_id,
                     const nx_udp_packet *, size_t count, uint32_t timeout_ms,
                     nx_udp_done done, void *user);
    uint64_t (*receive)(nx_task_scope *, uint64_t generation, uint64_t socket_id,
                        const nx_udp_packet *, size_t count, uint32_t timeout_ms,
                        nx_udp_done done, void *user);
    /* Optional explicit local binding. Host binding policy takes precedence.
       Only unscoped addresses are supported. Zero port selects a free port. */
    uint64_t (*listen)(nx_task_scope *, uint64_t generation, const nx_socket_address *,
                       uint32_t flags, uint16_t *port);
    /* Bind and complete host socket protection before publishing a socket.
       local may be NULL to use the host default for the supplied family. */
    uint64_t (*open_async)(nx_task_scope *, uint64_t generation, uint8_t family,
                           const nx_socket_address *local, uint32_t flags, uint32_t timeout_ms,
                           nx_udp_open_done done, void *user);
    /* Optional connected direct outbound. Like open_async, applies host
       binding and protection before connecting. Copies both addresses.
       local may be NULL. peer needs an IP and nonzero port. The socket accepts
       replies only from peer. For send, leave family, port and scope_id zero
       or supply the same peer. A different destination rejects the batch.
       Completed packets always identify the peer. Check size before use. */
    uint64_t (*dial)(nx_task_scope *, uint64_t generation, const nx_socket_address *peer,
                     const nx_socket_address *local, uint32_t flags, uint32_t timeout_ms,
                     nx_udp_open_done done, void *user);
} nx_udp_v1;

/* Generic worker-local storage. A lease can back a UDP packet by copying
   its id and view. Do not modify base, capacity or lease. Borrow and release
   are all-or-nothing. A failed borrow leaves output unspecified and transfers
   no ownership. A failed release leaves every lease with the caller. */
#define NX_POOL_ABI 1u
#define NX_POOL_BATCH_MAX 32u
typedef struct nx_block_lease {
    uint64_t lease;
    nx_buffer buffer;
} nx_block_lease;

typedef struct nx_pool_v1 {
    uint32_t version, size;
    /* Each capacity is 1..65536, count is 1..NX_POOL_BATCH_MAX. */
    int (*borrow)(nx_task_scope *, const size_t *capacities, nx_block_lease *out, size_t count);
    /* Distinct idle leases only. Never access a submitted payload until its
       completion. Release any outstanding storage by the end of drained. */
    int (*release)(nx_task_scope *, const uint64_t *leases, size_t count);
} nx_pool_v1;

#define NX_TCP_ABI 1u
#define NX_TASK_EOF 5
/* Incoming connections and direct dials return a new stream id on success.
   Transfer completions return the original stream id and the byte prefix
   actually transferred, even on error. Do not replay that prefix. */
typedef void (*nx_tcp_done)(void *user, uint64_t task, uint64_t generation,
                            int status, uint64_t stream, size_t bytes);
/* Called once if a parked stream is retired without a successful resume.
   Release protocol state only. Never call host functions from this hook. */
typedef void (*nx_tcp_retire)(void *user, uint64_t ticket);
struct nx_destination;
typedef struct nx_tcp_v1 {
    uint32_t version, size;
    uint64_t (*listen)(nx_task_scope *, uint64_t generation, const nx_socket_address *, uint16_t *port);
    uint64_t (*accept)(nx_task_scope *, uint64_t generation, uint64_t listener,
                       uint32_t timeout_ms, nx_tcp_done, void *user);
    uint64_t (*dial)(nx_task_scope *, uint64_t generation, const nx_socket_address *,
                     uint32_t timeout_ms, nx_tcp_done, void *user);
    /* One accept per listener, one read and one write per stream. Descriptors
       are copied on submission. All referenced storage stays pinned until
       completion. Read into tailroom and write the payload in array order.
       Advance the caller's views by bytes. Each call can complete partially.
       Count is 1..NX_POOL_BATCH_MAX. Timeout must be positive. */
    uint64_t (*read)(nx_task_scope *, uint64_t generation, uint64_t stream,
                     const nx_block_lease *, size_t count, uint32_t timeout_ms, nx_tcp_done, void *user);
    uint64_t (*write)(nx_task_scope *, uint64_t generation, uint64_t stream,
                      const nx_block_lease *, size_t count, uint32_t timeout_ms, nx_tcp_done, void *user);
    /* Reject half-close while a write is pending. Reads remain available. */
    int (*shutdown_write)(nx_task_scope *, uint64_t stream);
    int (*close)(nx_task_scope *, uint64_t stream_or_listener);
    /* Route through the active host policy. Copies the destination. For
       encrypted tunnels use finish_write, since a protocol FIN may need I/O.
       A failed tunnel write is terminal: never replay it on a new stream. */
    uint64_t (*route)(nx_task_scope *, uint64_t generation, const struct nx_destination *,
                      uint32_t timeout_ms, nx_tcp_done, void *user);
    uint64_t (*finish_write)(nx_task_scope *, uint64_t generation, uint64_t stream,
                             uint32_t timeout_ms, nx_tcp_done, void *user);
    /* Uses only the configured host-stream outbound, including its TLS,
       authentication and connection pool. No fallback to route or direct. */
    uint64_t (*connect)(nx_task_scope *, uint64_t generation, const struct nx_destination *,
                        uint32_t timeout_ms, nx_tcp_done, void *user);
    /* Requires host-stream and host-tls. Timeout includes the verified
       handshake. Plain connect rejects TLS-bound profiles. No downgrade.
       Use finish_write to send close_notify. */
    uint64_t (*connect_tls)(nx_task_scope *, uint64_t generation, const struct nx_destination *,
                            uint32_t timeout_ms, nx_tcp_done, void *user);
    /* Returns 1 for a live TLS stream, 0 otherwise. On success the borrowed
       bytes are valid until close or network reset. Empty means no ALPN. */
    int (*alpn)(nx_task_scope *, uint64_t stream, const uint8_t **data, size_t *length);
    /* Optional exclusive reuse. After the protocol has authenticated its
       logical end, park an idle full-duplex stream. Success invalidates the
       stream ID and returns a one-use ticket scoped to this worker and
       generation. No in-flight, failed, EOF or half-closed stream may park.
       The plugin retains protocol state and associates it with the ticket.
       It must never mix identities, destinations or dial policies.
       Resume returns a fresh stream ID or zero on miss. Discard releases an
       idle ticket. Tickets expire after idle_ms or on reset/reclaim/stop.
       All three calls are synchronous, never wait for I/O, and return zero
       on invalid input. A failed park leaves ownership unchanged. */
    uint64_t (*park)(nx_task_scope *, uint64_t generation, uint64_t stream, uint32_t idle_ms,
                     nx_tcp_retire retire, void *user);
    uint64_t (*resume)(nx_task_scope *, uint64_t generation, uint64_t ticket);
    int (*discard)(nx_task_scope *, uint64_t generation, uint64_t ticket);
    /* One task and absolute deadline for the entire batch. Same leases,
       pinning and directional exclusion as read/write. OK means all tailroom
       was filled or all payload sent. EOF, timeout, cancellation and errors
       report the completed prefix, which must not be replayed. */
    uint64_t (*read_exact)(nx_task_scope *, uint64_t generation, uint64_t stream,
                           const nx_block_lease *, size_t count, uint32_t timeout_ms, nx_tcp_done, void *user);
    uint64_t (*write_all)(nx_task_scope *, uint64_t generation, uint64_t stream,
                          const nx_block_lease *, size_t count, uint32_t timeout_ms, nx_tcp_done, void *user);
} nx_tcp_v1;

NX_SDK_INLINE int nx_tcp_has_exact_io(const nx_tcp_v1 *tcp) {
    return tcp && tcp->version == NX_TCP_ABI &&
        tcp->size >= offsetof(nx_tcp_v1, write_all) + sizeof(tcp->write_all) &&
        tcp->read_exact && tcp->write_all;
}

NX_SDK_INLINE int nx_tcp_has_reuse(const nx_tcp_v1 *tcp) {
    return tcp && tcp->version == NX_TCP_ABI &&
        tcp->size >= offsetof(nx_tcp_v1, discard) + sizeof(tcp->discard) &&
        tcp->park && tcp->resume && tcp->discard;
}

/* Lifetime totals for one worker scope, including completed prefixes on
   failure. Live handles include listeners and parked streams. The current callback is no
   longer pending. Values are payload bytes, excluding transport overhead. */
typedef struct nx_scope_stats_v1 {
    uint64_t tcp_read, tcp_written, udp_received, udp_sent;
    uint64_t tcp_handles, udp_handles, pending;
} nx_scope_stats_v1;

#define NX_QUIC_ABI 1u
#define NX_QUIC_READY 1u
#define NX_QUIC_DATA 2u
#define NX_QUIC_FIN 4u /* ORed into DATA */
#define NX_QUIC_ACK 8u
#define NX_QUIC_CLOSED 16u
#define NX_QUIC_RESET 32u
#define NX_QUIC_STOP 64u
#define NX_QUIC_DATAGRAM 128u
#define NX_QUIC_WRITABLE 256u
#define NX_QUIC_CONFIRMED 512u

/* Events are synchronous within step(). Do not reenter the QUIC table.
   DATA and DATAGRAM borrow bytes for the callback only. ACK uses code as the byte count and releases
   [offset,offset+code) of a stream. RESET reports final offset and
   application error. CLOSED releases all stream storage and reports
   receive and transmit errors in offset and code. Return 0 on success. */
typedef int (*nx_quic_event)(void *user, uint32_t event, int64_t stream,
                             uint64_t offset, const uint8_t *data, size_t length, uint64_t code);
#define NX_QUIC_INPUT 1u
#define NX_QUIC_FLUSH 2u
#define NX_QUIC_SEND 3u
#define NX_QUIC_SEND_FIN 4u
#define NX_QUIC_SEND_DATAGRAM 5u
#define NX_QUIC_OPEN_BIDI 6u
#define NX_QUIC_OPEN_UNI 7u
#define NX_QUIC_CONSUME 8u
#define NX_QUIC_ABORT 9u
/* Final operation in a batch. Produces CONNECTION_CLOSE using application
   error value after handshake, or transport NO_ERROR before handshake.
   Send the output, then dispose with close(). No subsequent step is valid. */
#define NX_QUIC_SHUTDOWN 10u
/* Apply the negotiated rate (bytes/second) between completed sends.
   Zero restores the configured congestion controller. Check accepted. */
#define NX_QUIC_RATE 11u
#define NX_QUIC_RATE_NO_COMPENSATION 12u
#define NX_QUIC_UNKNOWN 0u
#define NX_QUIC_HANDSHAKING 1u
#define NX_QUIC_ACTIVE 2u
#define NX_QUIC_CLOSING 3u
#define NX_QUIC_PEER_CLOSED 4u
#define NX_QUIC_HANDSHAKE_TIMEOUT 5u
#define NX_QUIC_FAILED 6u
/* INPUT takes one wire packet from the configured peer. FLUSH, SEND,
   SEND_FIN and SEND_DATAGRAM write at most one wire packet (capacity
   >= 1500, disjoint from input). Send each produced packet in order,
   even if accepted is false. Stream data must remain immutable until
   ACK, CLOSED or connection disposal. Datagram data is borrowed only
   during step. CONSUME credits delivered stream bytes using value.
   ABORT uses value as application error. OPEN returns stream, including
   zero. If blocked, retry after input or expiry, never spin. */
typedef struct nx_quic_op {
    uint32_t kind, accepted;
    int64_t stream;
    uint64_t value;
    const uint8_t *data;
    size_t length;
    uint8_t *packet;
    size_t capacity;
    size_t produced, consumed;
} nx_quic_op;

/* Header names and values are explicit byte ranges. Received fields
   are borrowed only during this callback. Return zero on success.
   Never call back into the QUIC table during this callback. */
typedef struct nx_h3_field {
    const char *name, *value;
    size_t name_size, value_size;
} nx_h3_field;
typedef int (*nx_h3_headers)(void *user, const nx_h3_field *, size_t count);

typedef struct nx_quic_v1 {
    uint32_t version, size;
    /* One client connection on a fixed local/peer path. The plugin
       transports packets via async UDP or its own datagram layer. */
    uint64_t (*create)(nx_task_scope *, uint64_t generation, const nx_socket_address *local,
                       const nx_socket_address *peer, uint32_t handshake_ms, nx_quic_event, void *user);
    /* Processes a batch and any due timer, returning 1 on success.
       Schedule the next step after delay_ms (UINT32_MAX means unarmed).
       Zero ops is a timer tick. On failure dispose before freeing data. */
    int (*step)(nx_task_scope *, uint64_t connection, nx_quic_op *, size_t count, uint32_t *delay_ms);
    /* Local disposal, no callbacks. All ids expire before network_changed
       and drained. Keep event context alive until then or explicit close. */
    int (*close)(nx_task_scope *, uint64_t connection);
    /* Fixed-path server demultiplexer. Return the existing id or reserve
       a new one for a v1 Initial. Only new sessions bind event/user and
       set created=1. No packet is consumed here. Pass the same datagram
       to step(INPUT) exactly once on success. Reject unknown short packets,
       stale generations and path changes with zero. */
    uint64_t (*accept)(nx_task_scope *, uint64_t generation, const nx_socket_address *local,
                       const nx_socket_address *peer, const uint8_t *packet, size_t length,
                       uint32_t handshake_ms, nx_quic_event, void *user, int *created);
    /* TLS 1.3 exporter on a completed handshake. Binary label and context.
       Writes 32 bytes on success. The exporter master stays in the host. */
    int (*export32)(nx_task_scope *, uint64_t connection, const uint8_t *label, size_t label_size,
                    const uint8_t *context, size_t context_size, uint8_t *out);
    /* Publish a client only after application authentication. A nonzero
       group identifies the plugin's identity and transport policy within
       one scope. Zero withdraws without interrupting existing streams.
       acquire opens a fresh bidi stream and returns the owner connection
       or zero. It never rebinds the event callback or creates a connection. */
    int (*publish)(nx_task_scope *, uint64_t connection, uint64_t group);
    uint64_t (*acquire)(nx_task_scope *, uint64_t generation, uint64_t group,
                        const nx_socket_address *peer, int64_t *stream);
    /* Optional header-only HTTP/3 bootstrap on stream 0. Enable immediately
       after create/accept, before the first step. Reserves all uni streams
       for H3 control and QPACK. Other bidi streams remain raw. Submit once
       after READY (server: after request headers), then FLUSH. All fields
       are copied by the host and never indexed. No request/response body. */
    int (*enable_h3)(nx_task_scope *, uint64_t connection, nx_h3_headers);
    int (*submit_h3)(nx_task_scope *, uint64_t connection, const nx_h3_field *, size_t count);
    /* Query after a failed step, before close. No callbacks or timers.
       Invalid, stale or reentrant handles return NX_QUIC_UNKNOWN. */
    uint32_t (*state)(nx_task_scope *, uint64_t connection);
} nx_quic_v1;

typedef struct nx_runtime_v1 {
    uint32_t version, size;
    /* Use only on the owning executor, from lifecycle or completion callbacks.
       A zero ID means rejected (invalid input, stale generation, resource limit
       or stopping). A completion never runs synchronously with submission.
       Bootstrap resolution uses the host local resolver and never follows a
       proxy detour. The host copies the name. timeout_ms must be positive. */
    uint64_t (*resolve)(nx_task_scope *scope, uint64_t generation,
                        const char *name, size_t length, uint32_t timeout_ms,
                        nx_task_done done, void *user);
    /* Zero delay posts work to a later executor turn. */
    uint64_t (*schedule)(nx_task_scope *scope, uint64_t generation,
                         uint32_t delay_ms, nx_task_done done, void *user);
    /* Returns 1 if cancellation was requested, 0 for an unknown or finished
       task. The caller retains user storage until completion. */
    int (*cancel)(nx_task_scope *scope, uint64_t task);
    /* Check runtime size before reading this optional tail. */
    const nx_udp_v1 *udp;
    /* Optional tail. Check size and NX_POOL_ABI before use. */
    const nx_pool_v1 *pool;
    const nx_tcp_v1 *tcp;
    int (*snapshot)(nx_task_scope *, nx_scope_stats_v1 *out);
    const nx_quic_v1 *quic; /* optional, check size and NX_QUIC_ABI */
    /* A service with the host's clock-source grant may publish a correction
       relative to the system wall clock of its own runtime. The correction
       expires on the monotonic clock and is withdrawn on network change or
       stop. Returns 1 on success. A zero offset withdraws the correction;
       passing two zeros during bind checks the grant. Check size first. */
    int (*publish_wall_offset)(nx_task_scope *, uint64_t generation, int32_t offset_ms, uint32_t valid_ms);
} nx_runtime_v1;

/* One scope per configured identity and active relay worker. Different
   workers may execute concurrently. No lifecycle callbacks during check.
   All callbacks must return promptly without waiting or throwing.
   start opens admission. network_changed invalidates old work before the
   callback accepts new tasks. stop closes admission and requests cancellation.
   drained is the final callback, after all completions and before release.
   The scope is borrowed until drained returns. */
typedef struct nx_lifecycle_v1 {
    uint32_t version, size;
    void (*start)(void *configuration, nx_task_scope *scope, uint64_t generation);
    void (*network_changed)(void *configuration, nx_task_scope *scope, uint64_t generation);
    void (*stop)(void *configuration, nx_task_scope *scope);
    void (*drained)(void *configuration, nx_task_scope *scope);
} nx_lifecycle_v1;

#ifdef __cplusplus
}
#endif
#endif
