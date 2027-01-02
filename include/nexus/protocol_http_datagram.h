#ifndef NEXUS_PROTOCOL_HTTP_DATAGRAM_H
#define NEXUS_PROTOCOL_HTTP_DATAGRAM_H
#include "protocol_http.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NX_HTTP_DATAGRAM_EXTENSION "nexus.http.datagram"
#define NX_HTTP_DATAGRAM_ABI 1u
#define NX_HTTP_DATAGRAM_FIELDS 12u
#define NX_HTTP_DATAGRAM_SCRATCH 1024u
#define NX_HTTP_DATAGRAM_PREFIX 16u

typedef struct nx_http_datagram_headers {
    nx_http_field fields[NX_HTTP_DATAGRAM_FIELDS];
    size_t count;
    /* Fields may borrow this scratch, the inputs, or immutable module data.
       The host consumes the fields synchronously when submitting headers. */
    char scratch[NX_HTTP_DATAGRAM_SCRATCH];
} nx_http_datagram_headers;

typedef struct nx_http_datagram_v1 {
    uint32_t version, size;
    /* Select a datagram request and decode its routing target. Return 0 for
       an unrelated request, 1 on success, or -1 for a malformed request. */
    int (*target)(const nx_host_v1 *, const nx_http_message *, nx_destination *);
    int (*request)(const nx_host_v1 *, const nx_destination *, nx_http_text authority,
                   nx_http_text authorization, nx_http_datagram_headers *);
    int (*reply)(nx_http_datagram_headers *);
    int (*accept)(const nx_http_message *);
    /* Return 0 and the offset of a payload extending to the end, 1 to skip
       an unrelated context, or -1 for an invalid datagram. */
    int (*decode)(const uint8_t *, size_t, size_t *offset);
    /* Return the written prefix length or 0 to reject the payload length. */
    size_t (*prefix)(uint8_t output[NX_HTTP_DATAGRAM_PREFIX], size_t payload_bytes);
} nx_http_datagram_v1;

NX_SDK_INLINE const nx_http_datagram_v1 *nx_protocol_http_datagram(const nx_protocol_v4 *api) {
    return (const nx_http_datagram_v1 *)nx_protocol_extension(api, NX_HTTP_DATAGRAM_EXTENSION, NX_HTTP_DATAGRAM_ABI);
}

NX_SDK_INLINE int nx_http_datagram_valid(const nx_http_datagram_v1 *api) {
    return api && api->version == NX_HTTP_DATAGRAM_ABI && api->size >= sizeof(*api) &&
        api->target && api->request && api->reply && api->accept && api->decode && api->prefix;
}

#ifdef __cplusplus
}
#endif
#endif
