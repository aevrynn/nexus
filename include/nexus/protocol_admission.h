#ifndef NEXUS_PROTOCOL_ADMISSION_H
#define NEXUS_PROTOCOL_ADMISSION_H
#include "protocol_plugin.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Admission for a request on an authenticated stream. The module authenticates
   a principal and reports a destination or a configured fallback. The host
   never exposes its route, TLS, socket or credential objects. */
#define NX_ADMISSION_EXTENSION "nexus.admission"
#define NX_ADMISSION_ABI 2u
#define NX_CARRIER_TLS 0u
#define NX_CARRIER_HTTP 1u
#define NX_CARRIER_HTTP_TUNNEL 2u
#define NX_ADMISSION_FALLBACK 7
#define NX_NO_INDEX SIZE_MAX
#define NX_DEFAULT_BACKEND (SIZE_MAX-1u)
#define NX_INVALID_USERS (-1)
#define NX_INVALID_NAME (-2)
#define NX_DUPLICATE_KEY (-3)
#define NX_INVALID_ALPN (-4)
#define NX_INVALID_BACKEND (-5)
#define NX_ADMISSION_MEMORY (-6)
#define NX_ADMISSION_REJECT (-7)

typedef struct nx_text_view {
    const char *data;
    size_t size;
} nx_text_view;
typedef struct nx_backend_view {
    nx_text_view alpn;
    size_t host_size;
    uint16_t port;
} nx_backend_view;

typedef struct nx_admission_config {
    uint32_t version, size, carrier;
    const nx_options_v1 *options; /* digest-only passwords in user order */
    const nx_text_view *names; /* options->passwords->count entries */
    const nx_text_view *alpn;
    size_t alpn_count;
    const nx_backend_view *fallback, *overrides;
    size_t override_count;
    int (*equal)(const uint8_t *left, const uint8_t *right, size_t length);
} nx_admission_config;

typedef struct nx_admission_result {
    size_t count, consumed, principal, fallback;
    nx_destination target;
} nx_admission_result;

typedef struct nx_admission_v2 {
    uint32_t version, size;
    uint32_t words; /* 0..8192 zeroed scratch words per request */
    uint32_t max_header; /* 1..65536, may read ahead within the host buffer */
    /* Configuration and arguments are borrowed during prepare. Success
       returns NX_READY and an immutable module-owned listener. The equal
       callback and the host services remain valid through destroy. */
    int (*prepare)(const nx_host_v1 *host, const nx_admission_config *settings, void **listener);
    void (*destroy)(void *listener);
    /* ALPN values remain valid until destroy. A required protocol is a
       single value. Otherwise the list is in server preference order. */
    const nx_text_view *(*preferences)(const void *listener, size_t *count, int *required);
    /* Start with an empty prefix. NX_READ_PREFIX appends a nonempty read up
       to count total bytes. NX_READY supplies an authenticated principal
       index, a destination and the number of bytes consumed. The host keeps
       the remaining payload. NX_ADMISSION_FALLBACK replays the original
       prefix to a configured backend index or NX_DEFAULT_BACKEND. EOF means
       orderly end of input. Errors and cancellation never authorize replay.
       Scratch may contain only values, no pointers or external resources. */
    int (*step)(const void *listener, uint64_t *scratch, const uint8_t *prefix, size_t capacity,
                size_t received, int eof, nx_text_view alpn, nx_admission_result *result);
} nx_admission_v2;

NX_SDK_INLINE const nx_admission_v2 *nx_protocol_admission(const nx_protocol_v4 *api) {
    return (const nx_admission_v2 *)nx_protocol_extension(api, NX_ADMISSION_EXTENSION, NX_ADMISSION_ABI);
}

NX_SDK_INLINE int nx_admission_valid(const nx_admission_v2 *api) {
    return api && api->version == NX_ADMISSION_ABI && api->size >= sizeof(*api) &&
           api->words <= 8192 && api->max_header && api->max_header <= 65536 &&
           api->prepare && api->destroy && api->preferences && api->step;
}
#ifdef __cplusplus
}
#endif
#endif
