#ifndef NEXUS_PROTOCOL_STREAM_TRANSFORM_H
#define NEXUS_PROTOCOL_STREAM_TRANSFORM_H
#include "protocol_keyed.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NX_STREAM_TRANSFORM_EXTENSION "nexus.stream.transform"
#define NX_STREAM_TRANSFORM_ABI 1u
#define NX_STREAM_TRANSFORM_RECEIVE 1u
#define NX_STREAM_TRANSFORM_SEND 2u
#define NX_STREAM_TRANSFORM_LOW_LATENCY 4u

typedef struct nx_stream_transform_part {
    const uint8_t *data;
    size_t size;
} nx_stream_transform_part;

typedef struct nx_stream_transform_write {
    nx_stream_transform_part parts[2];
    uint32_t delay_ms; /* Before submitting these parts. */
} nx_stream_transform_write;

typedef struct nx_stream_transform_v1 {
    uint32_t version, size;
    void *(*configure)(const nx_key_services_v1 *, const nx_options_v1 *, uint32_t *flags);
    void (*release)(void *profile);
    /* One instance per stream. The immutable profile remains alive until
       close. The executor interleaves one receive and one send. */
    void *(*open)(const void *profile);
    void (*close)(void *instance);
    /* NX_MORE consumes the whole span. NX_PASSTHROUGH consumes only the
       prefix and permanently leaves this direction to the lower stream. */
    int (*receive)(void *instance, const uint8_t *, size_t, size_t *consumed);
    /* first marks a new write. Input is unchanged across subsequent steps.
       Returned parts remain valid until the next send step or close, including
       while receive runs. NX_MORE continues the write, NX_READY finishes it,
       and NX_PASSTHROUGH finishes it and leaves future writes to the lower
       stream. A negative result aborts the connection. */
    int (*send)(void *instance, const uint8_t *, size_t, int first, nx_stream_transform_write *);
} nx_stream_transform_v1;

NX_SDK_INLINE const nx_stream_transform_v1 *nx_protocol_stream_transform(const nx_protocol_v4 *api) {
    return (const nx_stream_transform_v1 *)nx_protocol_extension(api, NX_STREAM_TRANSFORM_EXTENSION,
                                                                NX_STREAM_TRANSFORM_ABI);
}
NX_SDK_INLINE int nx_stream_transform_valid(const nx_stream_transform_v1 *api) {
    return api && api->version == NX_STREAM_TRANSFORM_ABI && api->size >= sizeof(*api) &&
        api->configure && api->release && api->open && api->close && api->receive && api->send;
}

#ifdef __cplusplus
}
#endif
#endif
