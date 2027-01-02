#ifndef NEXUS_PROTOCOL_DATAGRAM_TRANSFORM_H
#define NEXUS_PROTOCOL_DATAGRAM_TRANSFORM_H
#include "protocol_keyed.h"
#include "protocol_runtime.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NX_DATAGRAM_TRANSFORM_EXTENSION "nexus.datagram.transform"
#define NX_DATAGRAM_TRANSFORM_ABI 1u
#define NX_DATAGRAM_TRANSFORM_NOISE 1u

typedef struct nx_datagram_transform_plan {
    uint16_t headroom, tailroom;
    uint32_t flags;
} nx_datagram_transform_plan;

/* Noise bytes are borrowed through the synchronous callback. The host can
   decline a packet when its queue or path MTU cannot accommodate it. */
typedef int (*nx_datagram_emit)(void *, const uint8_t *, size_t, uint64_t delay_ns);

typedef struct nx_datagram_transform_v1 {
    uint32_t version, size;
    void *(*configure)(const nx_key_services_v1 *, const nx_options_v1 *, nx_datagram_transform_plan *);
    void (*release)(void *profile);
    /* Each active lower port owns one instance and drives it on its executor.
       The immutable profile remains alive until every instance is closed. */
    void *(*open)(const void *profile);
    void (*close)(void *instance);
    /* The host places the original packet at the configured headroom.
       Both operations adjust only the borrowed range and its actual bytes.
       Zero accepts, positive drops a packet, negative indicates fatal error. */
    int (*encode)(void *instance, nx_buffer *);
    int (*decode)(void *instance, nx_buffer *);
    int (*noise)(void *instance, const nx_socket_address *, uint64_t now_ns, nx_datagram_emit, void *);
} nx_datagram_transform_v1;

NX_SDK_INLINE const nx_datagram_transform_v1 *nx_protocol_datagram_transform(const nx_protocol_v4 *api) {
    return (const nx_datagram_transform_v1 *)nx_protocol_extension(api, NX_DATAGRAM_TRANSFORM_EXTENSION,
                                                                  NX_DATAGRAM_TRANSFORM_ABI);
}
NX_SDK_INLINE int nx_datagram_transform_valid(const nx_datagram_transform_v1 *api) {
    return api && api->version == NX_DATAGRAM_TRANSFORM_ABI && api->size >= sizeof(*api) &&
        api->configure && api->release && api->open && api->close && api->encode && api->decode;
}

#ifdef __cplusplus
}
#endif
#endif
