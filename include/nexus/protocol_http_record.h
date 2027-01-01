#ifndef NEXUS_PROTOCOL_HTTP_RECORD_H
#define NEXUS_PROTOCOL_HTTP_RECORD_H
#include "protocol_plugin.h"

#ifdef __cplusplus
extern "C" {
#endif

/* An HTTP byte tunnel can frame its DATA using this optional role. All
   callbacks are synchronous. Output ranges refer to input and remain
   valid only while the host keeps that input. A record consumes bytes
   only on success. The host pins fragmented input and controls credit. */
#define NX_HTTP_RECORD_EXTENSION "nexus.http.record"
#define NX_HTTP_RECORD_ABI 1u
#define NX_HTTP_RECORD_PREFIX_CAPACITY 16u
#define NX_HTTP_RECORD_INCOMPLETE 0
#define NX_HTTP_RECORD_READY 1
#define NX_HTTP_RECORD_MALFORMED (-1)
#define NX_HTTP_RECORD_TOO_LARGE (-2)
#define NX_HTTP_RECORD_UNSUPPORTED (-3)

typedef struct nx_http_record {
    size_t wire_bytes, payload_offset, payload_bytes;
} nx_http_record;

typedef struct nx_http_record_v1 {
    uint32_t version, size;
    /* Place the prefix in caller storage. The unmodified payload follows. */
    int (*prefix)(size_t payload_bytes, size_t payload_limit,
                  uint8_t out[NX_HTTP_RECORD_PREFIX_CAPACITY], size_t *written);
    int (*inspect)(const uint8_t *wire, size_t wire_bytes, size_t record_limit, size_t payload_limit, nx_http_record *record);
} nx_http_record_v1;

NX_SDK_INLINE const nx_http_record_v1 *nx_protocol_http_record(const nx_protocol_v4 *api) {
    return (const nx_http_record_v1 *)nx_protocol_extension(api, NX_HTTP_RECORD_EXTENSION, NX_HTTP_RECORD_ABI);
}
NX_SDK_INLINE int nx_http_record_valid(const nx_http_record_v1 *api) {
    return api && api->version == NX_HTTP_RECORD_ABI && api->size >= sizeof(*api) && api->prefix && api->inspect;
}

#ifdef __cplusplus
}
#endif
#endif
