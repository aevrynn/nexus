#ifndef NEXUS_PROTOCOL_HTTP_RECORD_H
#define NEXUS_PROTOCOL_HTTP_RECORD_H
#include "protocol_http.h"
#include "protocol_options.h"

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
    /* The two segments form one logical, ordered byte range. */
    int (*inspect)(const uint8_t *first, size_t first_bytes, const uint8_t *second,
                   size_t second_bytes, size_t record_limit, size_t payload_limit, nx_http_record *record);
} nx_http_record_v1;

NX_SDK_INLINE const nx_http_record_v1 *nx_protocol_http_record(const nx_protocol_v4 *api) {
    return (const nx_http_record_v1 *)nx_protocol_extension(api, NX_HTTP_RECORD_EXTENSION, NX_HTTP_RECORD_ABI);
}
NX_SDK_INLINE int nx_http_record_valid(const nx_http_record_v1 *api) {
    return api && api->version == NX_HTTP_RECORD_ABI && api->size >= sizeof(*api) && api->prefix && api->inspect;
}

/* Header rules for an HTTP byte tunnel. Fields include HTTP/2 pseudo-fields
   in wire order. Outgoing views remain valid through synchronous submit.
   Exchange state is initially zero and may move between calls. */
#define NX_HTTP_TUNNEL_EXTENSION "nexus.http.tunnel"
#define NX_HTTP_TUNNEL_ABI 1u
#define NX_HTTP_TUNNEL_FIELDS 8u
#define NX_HTTP_TUNNEL_REQUEST 0u
#define NX_HTTP_TUNNEL_RESPONSE 1u
#define NX_HTTP_TUNNEL_TRAILERS 2u

typedef struct nx_http_tunnel_response {
    uint32_t status;
    uint8_t initial, ended, has_status;
} nx_http_tunnel_response;

typedef struct nx_http_tunnel_bind {
    nx_http_text default_authority;
    uint8_t client, secure;
} nx_http_tunnel_bind;

/* Limits describe the HTTP session and one DATA record. A zero stream or
   session limit permits the host to admit any count within its budgets.
   response_flags is opaque to the host. */
typedef struct nx_http_tunnel_plan {
    size_t input_window, output_bytes, library_bytes, max_sessions;
    size_t record_bytes, payload_bytes, output_payload;
    uint32_t max_concurrent_streams, idle_timeout_ms, ping_timeout_ms;
    uint32_t response_flags;
    uint8_t permit_without_stream;
} nx_http_tunnel_plan;

typedef struct nx_http_tunnel_v1 {
    uint32_t version, size;
    /* Options and bind views are borrowed through configure. Publish plan
       only on success. Each profile pins its own copied option values. */
    void *(*configure)(const nx_options_v1 *options, const nx_http_tunnel_bind *bind, nx_http_tunnel_plan *plan);
    void (*release)(void *profile);
    /* TRAILERS borrows status_text through submission. Other kinds ignore it. */
    size_t (*headers)(const void *profile, unsigned kind, nx_http_text status_text, nx_http_field *out);
    /* Accepted requests return zero; absent peer timeout returns -1 in timeout_ns. */
    int (*request)(const void *profile, const nx_http_field *, size_t, int64_t *timeout_ns);
    int (*response)(nx_http_tunnel_response *, unsigned flags, const nx_http_field *, size_t, int end_stream);
    int (*end)(nx_http_tunnel_response *, unsigned flags);
} nx_http_tunnel_v1;

NX_SDK_INLINE const nx_http_tunnel_v1 *nx_protocol_http_tunnel(const nx_protocol_v4 *api) {
    return (const nx_http_tunnel_v1 *)nx_protocol_extension(api, NX_HTTP_TUNNEL_EXTENSION, NX_HTTP_TUNNEL_ABI);
}
NX_SDK_INLINE int nx_http_tunnel_valid(const nx_http_tunnel_v1 *api) {
    return api && api->version == NX_HTTP_TUNNEL_ABI && api->size >= sizeof(*api) &&
        api->configure && api->release && api->headers && api->request && api->response && api->end;
}

#ifdef __cplusplus
}
#endif
#endif
