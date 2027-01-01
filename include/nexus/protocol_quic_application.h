#ifndef NEXUS_PROTOCOL_QUIC_APPLICATION_H
#define NEXUS_PROTOCOL_QUIC_APPLICATION_H
#include "protocol_plugin.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NX_QUIC_APPLICATION_EXTENSION "nexus.quic-application"
#define NX_QUIC_APPLICATION_ABI 1u
#define NX_QUIC_PORT_ABI 1u

/* A port represents one physical QUIC connection on its owning worker.
   It lives until destroy returns. All views are synchronous unless a
   specific operation documents a lease. No call can block, throw or
   invoke a protocol event recursively. Sizes and ports are host order. */
typedef struct nx_quic_bytes {
    const uint8_t *data;
    size_t size;
} nx_quic_bytes;
typedef struct nx_quic_stream {
    int64_t id;
    /* Only the module reads or modifies state. The host conveys it back
       until the final STREAM_DESTROY event even if the native stream
       has closed. The address of this descriptor is not stable. */
    void *state;
} nx_quic_stream;

enum nx_quic_signal {
    NX_QUIC_HANDSHAKE_DONE, NX_QUIC_EARLY_OFFER, NX_QUIC_EARLY_ACCEPT,
    NX_QUIC_EARLY_REJECT, NX_QUIC_TIMEOUT, NX_QUIC_STOPPING
};
enum nx_quic_stream_signal {
    NX_QUIC_STREAM_SENT, NX_QUIC_STREAM_ACK, NX_QUIC_STREAM_WRITABLE,
    NX_QUIC_STREAM_RESET, NX_QUIC_STREAM_STOP, NX_QUIC_STREAM_CLOSED,
    NX_QUIC_STREAM_DESTROY
};
enum nx_quic_stream_flags {
    NX_QUIC_UNIDIRECTIONAL = 1, NX_QUIC_HTTP = 2, NX_QUIC_END = 4,
    NX_QUIC_EARLY = 8, NX_QUIC_TRAILERS = 16, NX_QUIC_CONTROL = 32
};
enum nx_quic_accept {
    NX_QUIC_OK = 0, NX_QUIC_BLOCKED = 1, NX_QUIC_ERROR = -1,
    NX_QUIC_DENIED = -2, NX_QUIC_RETRY = -3
};

typedef struct nx_quic_port_v1 {
    uint32_t version, size;
    void *context;
    /* Open a local stream, borrowing the descriptor for this callback.
       Returns NULL for insufficient stream credit or a closing port. */
    nx_quic_stream *(*open)(void *, uint32_t flags);
    /* Queue a header section on the indicated HTTP/3 stream. NX_QUIC_END
       terminates the body. Fields are copied before returning. */
    int (*headers)(void *, int64_t stream, const nx_h3_field *, size_t count, uint32_t flags);
    /* Write a body or raw stream data. The host copies the accepted prefix.
       NX_QUIC_END is accepted only on OK with all bytes consumed. A blocked
       write resumes after STREAM_WRITABLE or a terminal stream event. */
    int (*write)(void *, int64_t stream, nx_quic_bytes bytes, uint32_t flags, size_t *consumed);
    int (*reset)(void *, int64_t stream, uint64_t error);
    /* A nonnegative stream selects HTTP datagrams. A negative stream
       selects raw QUIC datagrams. Limit excludes the HTTP stream prefix.
       No retained views. BLOCKED accepts none of the datagram. */
    size_t (*datagram_limit)(void *, int64_t stream);
    int (*datagram)(void *, int64_t stream, nx_quic_bytes header, nx_quic_bytes payload);
    /* Credit bytes previously withheld by data(). */
    int (*consume)(void *, int64_t stream, size_t bytes);
    /* RFC 8446 exporter, 32-byte result. Only after HANDSHAKE_DONE. */
    int (*export32)(void *, nx_quic_bytes label, nx_quic_bytes context, uint8_t out[32]);
    const struct nx_quic_forward_v1 *forward;
    const struct nx_quic_link_v1 *link;
    /* Optional atomic two-range stream write. OK copies both ranges,
       BLOCKED leaves both untouched. */
    int (*write_record)(void *, int64_t stream, nx_quic_bytes header, nx_quic_bytes payload);
} nx_quic_port_v1;

/* The opaque configuration is owned by this same module. One application
   per physical connection. The host provides its port before any early
   stream can arrive. On construction failure no other callback runs.
   Destroy after STOPPING, all child I/O and final stream notifications.
   All application events return NX_QUIC_OK or NX_QUIC_ERROR. */
typedef struct nx_quic_application_v1 {
    uint32_t version, size;
    void *(*create)(const void *configuration, uint32_t role, const nx_quic_port_v1 *port,
                    uint64_t now_ns);
    void (*destroy)(void *connection);
    /* HANDSHAKE_DONE/EARLY_OFFER value is peer max_datagram_frame_size. */
    int (*signal)(void *, uint32_t signal, uint64_t now_ns, uint64_t value);
    int (*headers)(void *, nx_quic_stream *, const nx_h3_field *, size_t count, uint32_t flags);
    /* Stream data ordered by offset. Credit may be smaller than bytes.size
       when the application retains the remainder. FIN is NX_QUIC_END. */
    int (*data)(void *, nx_quic_stream *, uint64_t offset, nx_quic_bytes bytes,
                uint32_t flags, size_t *credit);
    /* ACK uses offset and byte length, RESET final offset and error code,
       STOP the error code, CLOSED both transport error codes. */
    int (*stream_event)(void *, nx_quic_stream *, uint32_t signal, uint64_t offset, uint64_t code);
    int (*datagram)(void *, int64_t stream, nx_quic_bytes bytes, uint64_t now_ns);
    /* Optional absolute monotonic deadline. Zero means no timer. */
    uint64_t (*expiry)(const void *);
} nx_quic_application_v1;

NX_SDK_INLINE int nx_quic_application_valid(const nx_quic_application_v1 *api) {
    return api && api->version == NX_QUIC_APPLICATION_ABI &&
        api->size >= offsetof(nx_quic_application_v1, expiry) + sizeof(api->expiry) &&
        api->create && api->destroy && api->signal && api->data &&
        api->stream_event && api->datagram;
}

#ifdef __cplusplus
}
#endif
#endif
