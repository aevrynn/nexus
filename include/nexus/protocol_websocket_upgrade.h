#ifndef NEXUS_PROTOCOL_WEBSOCKET_UPGRADE_H
#define NEXUS_PROTOCOL_WEBSOCKET_UPGRADE_H
#include "protocol_http_upgrade.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NX_WEBSOCKET_UPGRADE_EXTENSION "nexus.websocket.upgrade"
#define NX_WEBSOCKET_UPGRADE_ABI 1u
#define NX_WEBSOCKET_PROOF_BYTES 28u

typedef int (*nx_websocket_digest)(const uint8_t *input, size_t size, uint8_t output[20]);

typedef struct nx_websocket_upgrade_options {
    nx_http_upgrade_options http;
    nx_http_text early_header;
    uint32_t max_early_data;
} nx_websocket_upgrade_options;

typedef struct nx_websocket_offer {
    char proof[NX_WEBSOCKET_PROOF_BYTES];
    uint8_t stream_fin;
} nx_websocket_offer;

typedef struct nx_websocket_upgrade_output {
    nx_http_text header;
    const uint8_t *early_data;
    size_t early_bytes;
    void *owner;
    uint8_t stream_fin;
} nx_websocket_upgrade_output;

typedef struct nx_websocket_upgrade_v1 {
    uint32_t version, size;
    void *(*prepare)(const nx_websocket_upgrade_options *options, uint32_t *max_client_early);
    void (*release)(void *profile);
    /* Client generates 16 random bytes once per upgrade. The codec uses a
       synchronous host SHA-1 service for the RFC 6455 handshake proof. */
    int (*offer)(const void *profile, nx_websocket_digest, const uint8_t random[16],
                 const uint8_t *early, size_t early_bytes, nx_websocket_offer *, nx_websocket_upgrade_output *);
    /* The host passes exactly one complete received header. offer is NULL
       on the server. Reply and decoded early data remain valid while owner
       is retained. The host calls release_output once per returned owner. */
    int (*accept)(const void *profile, nx_websocket_digest, const nx_websocket_offer *offer,
                  nx_http_text header, nx_websocket_upgrade_output *);
    void (*release_output)(void *owner);
    /* Finish an already accepted generic service route. Fields borrow the
       host's parsed H1 header. Return an HTTP status and an owned response
       for 101. The caller releases that response through release_output. */
    int (*service)(nx_websocket_digest, const nx_http_field *, size_t field_count,
                   nx_http_text selected_protocol, nx_websocket_upgrade_output *);
} nx_websocket_upgrade_v1;

NX_SDK_INLINE const nx_websocket_upgrade_v1 *nx_protocol_websocket_upgrade(const nx_protocol_v4 *api) {
    return (const nx_websocket_upgrade_v1 *)nx_protocol_extension(api, NX_WEBSOCKET_UPGRADE_EXTENSION,
                                                                 NX_WEBSOCKET_UPGRADE_ABI);
}
NX_SDK_INLINE int nx_websocket_upgrade_valid(const nx_websocket_upgrade_v1 *api) {
    return api && api->version == NX_WEBSOCKET_UPGRADE_ABI && api->size >= sizeof(*api) &&
        api->prepare && api->release && api->offer && api->accept && api->release_output && api->service;
}

#ifdef __cplusplus
}
#endif
#endif
