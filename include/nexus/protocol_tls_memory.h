#ifndef NEXUS_PROTOCOL_TLS_MEMORY_H
#define NEXUS_PROTOCOL_TLS_MEMORY_H
#include "protocol_inline.h"
#include "protocol_options.h"
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NX_TLS_MEMORY_ABI 1u
#define NX_TLS_HANDSHAKING 0
#define NX_TLS_ESTABLISHED 1
#define NX_TLS_PEER_CLOSED 2
#define NX_TLS_REJECTED (-2)
#define NX_TLS_FAILED (-1)

/* A TLS layer carried inside independently framed records. The host owns
   the immutable profile, validation policy and record engine. A handle
   belongs to one worker. Times are absolute monotonic milliseconds.
   All views expire on the next operation on the same handle. */
typedef struct nx_tls_memory nx_tls_memory;
typedef struct nx_tls_bytes {
    const uint8_t *data;
    size_t size;
} nx_tls_bytes;

typedef struct nx_tls_memory_v1 {
    uint32_t version, size;
    const void *context;
    nx_tls_memory *(*open)(const void *context, uint64_t now_ms, uint64_t deadline_ms);
    void (*close)(nx_tls_memory *);
    /* Processes at most one record. Empty input advances handshake time.
       Consume the reported prefix and deliver the returned plaintext once.
       Always drain output before more input. NX_TLS_REJECTED distinguishes
       authentication failures. A final alert may remain after errors. */
    int (*feed)(nx_tls_memory *, nx_tls_bytes input, uint64_t now_ms,
                size_t *consumed, nx_tls_bytes *plain);
    nx_tls_bytes (*output)(const nx_tls_memory *);
    /* Only confirm bytes already accepted by the lower transport. */
    int (*written)(nx_tls_memory *, size_t count, uint64_t now_ms);
    /* Queue one application record after NX_TLS_ESTABLISHED. */
    int (*send)(nx_tls_memory *, nx_tls_bytes plain);
    /* Returns 1 with a verified certificate, 0 when absent, -1 on error. */
    int (*peer)(const nx_tls_memory *, nx_option_text *common_name);
} nx_tls_memory_v1;

NX_SDK_INLINE int nx_tls_memory_valid(const nx_tls_memory_v1 *api) {
    return api && api->version == NX_TLS_MEMORY_ABI && api->size >= sizeof(*api) &&
        api->open && api->close && api->feed && api->output && api->written && api->send && api->peer;
}
#ifdef __cplusplus
}
#endif
#endif
