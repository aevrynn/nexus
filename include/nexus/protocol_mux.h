#ifndef NEXUS_PROTOCOL_MUX_H
#define NEXUS_PROTOCOL_MUX_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define NX_MUX_CODEC 131072u
#define NX_MUX_ABI 1u
#define NX_MUX_INVALID (-1)
#define NX_MUX_UNSUPPORTED (-2)
#define NX_MUX_PORT (-3)
#define NX_MUX_DUPLICATE (-4)
#define NX_MUX_FULL (-5)
#define NX_MUX_EXHAUSTED (-6)
#define NX_MUX_CLOSED (-7)

/* All calls are synchronous. Buffers are borrowed and disjoint, lengths in
   bytes. Return NX_READY, NX_READ for a partial prefix or a negative error.
   The host owns authentication, all stream queues and the transport. */
typedef struct nx_mux_frame {
    uint32_t stream;
    uint16_t length;
    uint8_t command;
} nx_mux_frame;

/* One zero-initialized counter per session, serialized by its executor.
   Copy before admitting a stream and commit only after inserting its queue.
   Release exactly once per removed queue, even after close. */
typedef struct nx_mux_state {
    size_t active;
    uint32_t highest;
    uint8_t closed;
} nx_mux_state;

typedef struct nx_mux_frames_v1 {
    uint32_t size, header_bytes, max_payload;
    int (*read)(const uint8_t *input, size_t length, nx_mux_frame *frame);
    int (*write)(const nx_mux_frame *frame, uint8_t *output, size_t capacity);
    /* Pack a nonempty data block into complete consecutive PUSH frames. */
    int (*pack)(uint32_t stream, const uint8_t *input, size_t length,
                uint8_t *output, size_t capacity, size_t *written);
    /* requested=0 allocates a local ID. A nonzero ID admits a remote stream.
       limit=0 disables the stream count limit. Failures leave state unchanged. */
    int (*admit)(nx_mux_state *state, size_t limit, uint32_t requested);
    int (*release)(nx_mux_state *state);
} nx_mux_frames_v1;

#define NX_MUX_TCP 1u
#define NX_MUX_UDP 2u
#define NX_MUX_OPEN 4u
#define NX_MUX_VISION 8u
#define NX_MUX_ALLOW_PLAIN 16u

/* Exactly one of TCP, UDP or OPEN, optionally combined with VISION.
   OPEN has no address. Family is 0 (domain), 4 or 6, port in host order.
   Key is exactly key_bytes long. On read, key and address borrow input. */
typedef struct nx_mux_request {
    const uint8_t *key, *address;
    size_t length;
    uint16_t port;
    uint8_t family, flags;
} nx_mux_request;
typedef struct nx_mux_requests_v1 {
    uint32_t size, key_bytes, max_header;
    /* allowed combines accepted commands. VISION requires the flow unless
       ALLOW_PLAIN is also set. Input begins at the first header byte each
       time. used counts only the request, never trailing application bytes. */
    int (*read)(const uint8_t *input, size_t length, uint32_t allowed,
                nx_mux_request *request, size_t *used);
    int (*write)(const nx_mux_request *request, uint8_t *output, size_t capacity, size_t *used);
} nx_mux_requests_v1;

typedef struct nx_mux_v1 {
    uint32_t version, size;
    const char *name;
    const nx_mux_frames_v1 *frames;
    const nx_mux_requests_v1 *requests;
} nx_mux_v1;

static inline int nx_mux_valid(const nx_mux_v1 *api) {
    if (!api || api->version != NX_MUX_ABI ||
        api->size < offsetof(nx_mux_v1, requests) + sizeof(api->requests) || !api->name) return 0;
    const nx_mux_frames_v1 *f = api->frames;
    const nx_mux_requests_v1 *r = api->requests;
    return (f || r) &&
        (!f || (f->size >= offsetof(nx_mux_frames_v1, release) + sizeof(f->release) &&
                f->header_bytes && f->max_payload && f->read && f->write && f->pack && f->admit && f->release)) &&
        (!r || (r->size >= offsetof(nx_mux_requests_v1, write) + sizeof(r->write) &&
                r->key_bytes && r->max_header >= r->key_bytes && r->read && r->write));
}
#ifdef __cplusplus
}
#endif
#endif
