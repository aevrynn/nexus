#ifndef NEXUS_PROTOCOL_HTTP2_STREAM_H
#define NEXUS_PROTOCOL_HTTP2_STREAM_H
#include "protocol_http.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NX_HTTP2_STREAM_HOST_ABI 1u
#define NX_HTTP2_STREAM_FIELDS 24u
#define NX_HTTP2_STREAM_RECEIVE_END 1u
#define NX_HTTP2_STREAM_SEND_END 2u
#define NX_HTTP2_STREAM_CLOSED 4u
#define NX_HTTP2_STREAM_FLUSHED 8u

typedef struct nx_http2_stream_ticket {
    uint32_t slot, generation;
    int32_t id;
} nx_http2_stream_ticket;

typedef struct nx_http2_stream_bytes {
    const uint8_t *data;
    size_t size;
} nx_http2_stream_bytes;

typedef struct nx_http2_stream_view {
    nx_http2_stream_bytes input[2];
    uint32_t flags, status;
} nx_http2_stream_view;

typedef struct nx_http2_stream_plan {
    uint32_t max_streams;
    uint32_t stream_window;
    size_t memory_bytes, max_write;
} nx_http2_stream_plan;

/* A host HTTP/2 session over an already connected, ordered byte carrier.
   The owner runs these synchronous calls on one executor. It supplies
   exact written notification for each successful output(), and manages
   the connection's ordinary deadlines, standby and retirement. */
typedef struct nx_http2_stream_host_v1 {
    uint32_t version, size;
    void *(*create)(int client, const nx_http2_stream_plan *);
    void (*close)(void *);
    int (*receive)(void *, const uint8_t *, size_t, size_t *used);
    int (*output)(void *, uint8_t *, size_t, size_t *written);
    void (*written)(void *);
    /* NX_READY allows new requests, NX_WAIT represents remote stream
       credit or other backpressure, NX_FINISH marks graceful retirement. */
    int (*available)(const void *);
    int (*open)(void *, const nx_http_field *, size_t, nx_http2_stream_ticket *);
    int (*accept)(void *, nx_http2_stream_ticket *);
    /* Borrowed metadata and incoming ranges expire on the next host
       call that changes this session. Caller-owned arrays hold views. */
    int (*headers)(void *, nx_http2_stream_ticket, nx_http_field *, size_t *count);
    int (*inspect)(void *, nx_http2_stream_ticket, nx_http2_stream_view *);
    int (*consume)(void *, nx_http2_stream_ticket, size_t);
    int (*respond)(void *, nx_http2_stream_ticket, const nx_http_field *, size_t, int end);
    /* NX_WAIT leaves the entire input untouched. Accepted data is borrowed
       through writable completion or synchronous cancellation of the ticket.
       Already serialized output owns its bytes. */
    int (*send)(void *, nx_http2_stream_ticket, const uint8_t *, size_t, int end);
    /* reset 0 releases a fully completed ticket, 1 closes the peer's
       unfinished request with NO_ERROR, 2 cancels the stream. */
    void (*release)(void *, nx_http2_stream_ticket, int reset);
} nx_http2_stream_host_v1;

NX_SDK_INLINE int nx_http2_stream_host_valid(const nx_http2_stream_host_v1 *api) {
    return api && api->version == NX_HTTP2_STREAM_HOST_ABI && api->size >= sizeof(*api) &&
        api->create && api->close && api->receive && api->output && api->written && api->available && api->open &&
        api->accept && api->headers && api->inspect && api->consume && api->respond && api->send && api->release;
}

#ifdef __cplusplus
}
#endif
#endif
