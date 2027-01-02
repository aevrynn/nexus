#ifndef NEXUS_PROTOCOL_HTTP_UPGRADE_H
#define NEXUS_PROTOCOL_HTTP_UPGRADE_H
#include "protocol_http.h"
#include "protocol_options.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NX_HTTP_UPGRADE_EXTENSION "nexus.http.upgrade"
#define NX_HTTP_UPGRADE_ABI 2u

typedef struct nx_http_upgrade_options {
    nx_http_text authority, path; /* defaults supplied by the carrier */
    const nx_options_v1 *options; /* NULL when the caller supplies only defaults */
    uint8_t client;
} nx_http_upgrade_options;

typedef struct nx_http_upgrade_v2 {
    uint32_t version, size;
    /* Input views are valid through prepare. On success, release the profile
       through this table after all connections using it have completed. */
    void *(*prepare)(const nx_http_upgrade_options *);
    void (*release)(void *profile);
    /* The complete outgoing H1 header borrows the immutable profile. */
    nx_http_text (*outgoing)(const void *profile);
    /* Validate exactly one complete H1 request or response. The host keeps
       any bytes after the header for the upgraded stream. Return 0 to accept. */
    int (*accept)(const void *profile, nx_http_text header);
} nx_http_upgrade_v2;

NX_SDK_INLINE const nx_http_upgrade_v2 *nx_protocol_http_upgrade(const nx_protocol_v4 *api) {
    return (const nx_http_upgrade_v2 *)nx_protocol_extension(api, NX_HTTP_UPGRADE_EXTENSION, NX_HTTP_UPGRADE_ABI);
}
NX_SDK_INLINE int nx_http_upgrade_valid(const nx_http_upgrade_v2 *api) {
    return api && api->version == NX_HTTP_UPGRADE_ABI && api->size >= sizeof(*api) &&
        api->prepare && api->release && api->outgoing && api->accept;
}

#ifdef __cplusplus
}
#endif
#endif
