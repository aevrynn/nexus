#ifndef NEXUS_PROTOCOL_QUIC_FORWARD_H
#define NEXUS_PROTOCOL_QUIC_FORWARD_H
#include "protocol_quic_application.h"
#include "protocol_options.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NX_QUIC_FORWARD_ABI 1u
#define NX_QUIC_TUNNEL_ABI 1u
#define NX_QUIC_TUNNEL_EXTENSION "nexus.quic-tunnel"

enum nx_quic_route_flags {
    NX_QUIC_FIXED_PEER = 1, NX_QUIC_DONT_FRAGMENT = 2,
    NX_QUIC_ALLOW_EARLY = 4, NX_QUIC_ALLOW_WRITE = 8,
    NX_QUIC_RETIRE = 16
};
#define NX_QUIC_PENDING 2

/* A UDP handle is chosen by the module. Generation must be nonzero.
   Late results cannot address a new incarnation of the same handle. */
typedef struct nx_quic_flow {
    uint64_t id, generation;
} nx_quic_flow;
typedef struct nx_quic_target {
    const nx_destination *address;
    /* Optional authority instead of a binary address. Borrowed. */
    const char *authority;
    size_t length;
    int64_t stream; /* request stream for NX_QUIC_FIXED_PEER only */
} nx_quic_target;
typedef struct nx_quic_window {
    uint64_t data, bidi_streams, uni_streams, bidi_bytes, uni_bytes;
} nx_quic_window;
typedef struct nx_quic_credit {
    uint64_t uni_streams;
    size_t datagrams;
} nx_quic_credit;
typedef struct nx_quic_document {
    /* Exactly one source. A body view, a path relative to the configured
       root, or an HTTP/1.1 request with its configured upstream. */
    nx_quic_bytes body, path, origin, request;
    uint16_t port;
    uint8_t secure, head;
} nx_quic_document;

typedef struct nx_quic_forward_v1 {
    uint32_t version, size;
    /* All calls use port->context. Admission reserves the identity and
       quota first. Only publish makes queued requests visible. */
    int (*admit)(void *, const char *name, size_t length);
    int (*publish)(void *, uint32_t flags, uint64_t rate, int compensate);
    /* Transfer this stream to ordinary byte relay. Bytes after the
       protocol header in the current data call are preserved. Future
       DATA bypasses the plugin. On inbound a route result is mandatory.
       On outbound READY enables reads and writes. */
    int (*route_tcp)(void *, int64_t stream, nx_quic_target target);
    int (*ready)(void *, int64_t stream, int result);
    /* Create a host route. With FIXED_PEER the host resolves the
       destination, filters candidates with allow_peer and completes
       asynchronously through upstream_ready. Otherwise admission is
       synchronous and each datagram supplies its own destination. */
    int (*route_udp)(void *, nx_quic_flow, nx_quic_target target, uint32_t flags);
    int (*deliver)(void *, nx_quic_flow, nx_quic_target, nx_quic_bytes payload);
    void (*close_udp)(void *, nx_quic_flow);
    /* Host-formatted authority for HTTP style protocols. Writes at most
       capacity bytes. Zero means invalid input. No trailing NUL. */
    size_t (*authority)(const nx_destination *, char *output, size_t capacity);
    /* Optional stream and receive credit adjustments. */
    nx_quic_credit (*available)(void *);
    int (*expand)(void *, const nx_quic_window *);
    void (*reserve)(void *, size_t control_bytes, size_t replay_datagrams);
    int (*ticket)(void *, uint32_t lifetime_seconds, uint32_t count);
    /* Switch an undecided stream to HTTP/3. Replay prefix synchronously
       into the HTTP decoder after the application callback returns. */
    int (*http)(void *, int64_t stream, nx_quic_bytes prefix);
    /* Fetch via host file or HTTP service. Completion is delivered to
       document unless the stream is destroyed first. */
    int (*fetch)(void *, int64_t stream, const nx_quic_document *);
    /* Preserve input following a protocol prefix until route_tcp grants
       the stream. Before admission data() still receives ordered spans
       for quota checks and leaves their payload unconsumed. */
    int (*hold)(void *, int64_t stream);
    uint64_t (*now_ns)(void *);
} nx_quic_forward_v1;

typedef struct nx_quic_tunnel_v1 {
    uint32_t version, size;
    /* Required for outbound roles. Open a stream or association.
       A successful TCP operation
       supplies a nonnegative stream ID. On UDP use flow. BLOCKED means
       no admission, retry after a credit change. ALLOW_WRITE permits
       writes before a positive response. */
    int (*open_outbound)(void *, const nx_destination *, int64_t *stream,
                         nx_quic_flow *flow, uint32_t *flags, uint64_t now_ns);
    /* Required for inbound TCP routes. */
    int (*route_result)(void *, nx_quic_stream *, int result);
    /* BLOCKED accepts no prefix. On PENDING, pin the payload until
       accepted reports completion or the host calls cancel_send.
       Only one such lease can exist on a connection. */
    int (*send)(void *, nx_quic_flow, const nx_destination *, nx_quic_bytes payload, uint64_t now_ns);
    void (*close_udp)(void *, nx_quic_flow);
    /* Optional fixed UDP peer checks and upstream completion. */
    int (*allow_peer)(void *, nx_quic_flow, const nx_socket_address *);
    int (*upstream_ready)(void *, nx_quic_flow, int result);
    /* Optional local HTTP response. body is retained by the host for the
       duration of the callback. */
    int (*document)(void *, nx_quic_stream *, uint16_t status, nx_quic_bytes metadata, nx_quic_bytes body);
    int (*pending)(void *, nx_quic_bytes *header, nx_quic_bytes *payload);
    int (*accepted)(void *);
    void (*cancel_send)(void *);
} nx_quic_tunnel_v1;

#ifdef __cplusplus
}
#endif
#endif
