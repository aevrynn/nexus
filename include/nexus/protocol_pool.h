#ifndef NEXUS_PROTOCOL_POOL_H
#define NEXUS_PROTOCOL_POOL_H
#include "protocol_plugin.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Sequential logical streams on a connected carrier. State returned by
   transport.open belongs to the physical connection and survives park.
   The host isolates pools by configuration, worker, dial policy, carrier
   and network generation. Datagram associations never enter a pool. */
#define NX_STREAM_POOL_EXTENSION "nexus.stream-pool"
#define NX_STREAM_POOL_ABI 1u
#define NX_STREAM_EOF 7
#define NX_STREAM_REMOTE_ERROR (-32)

typedef struct nx_stream_cache_policy {
    uint32_t idle_limit; /* Outbound only. Zero disables caching. */
    uint32_t idle_ms;    /* Idle lifetime, or inbound wait for the next request. */
    uint32_t write_capacity; /* encode scratch size. 0 defaults to 16 KiB, maximum 128 KiB. */
    uint32_t io_timeout_ms; /* Default I/O deadline when the caller supplied none. */
} nx_stream_cache_policy;

/* The final encoder call closes a logical direction. It does not shut down
   the underlying carrier. decode returns NX_STREAM_EOF at a logical EOF
   and must account for every input byte, retaining any following prefix.
   A physical EOF is passed as final=1. Immediately after a handshake, decode
   may be called once with empty, non-final input to drain buffered bytes.

   The host calls park only after both logical directions completed and all
   I/O drained. Return 1 to keep this connection, otherwise the host destroys
   it. After successful park the next handshake starts with received=0 and
   the new destination, without a second open. The module must preserve
   authentication and any ordering state, and enforce identity continuity.
   A parked state may be destroyed without another handshake. */
typedef struct nx_stream_pool_v1 {
    uint32_t version, size;
    nx_stream_cache_policy (*policy)(const void *configuration);
    int (*park)(void *state);
    /* Optional alternative to result(state, 0, ...) with a routing error
       code. As with result, the host sends at most capacity bytes. */
    int (*failure)(void *state, uint8_t error, uint8_t *out, size_t capacity, size_t *written);
    /* A delayed acknowledgement allows sending ordinary data immediately.
       While pending, apply the outbound connect timeout to the first read.
       After decode returns NX_STREAM_REMOTE_ERROR, remote_error may supply
       the peer's code and a message borrowed until the next callback. */
    int (*awaiting_ack)(const void *state);
    nx_option_text (*remote_error)(const void *state, uint8_t *code);
} nx_stream_pool_v1;

NX_SDK_INLINE const nx_stream_pool_v1 *nx_protocol_stream_pool(const nx_protocol_v4 *api) {
    return (const nx_stream_pool_v1 *)nx_protocol_extension(api, NX_STREAM_POOL_EXTENSION, NX_STREAM_POOL_ABI);
}
NX_SDK_INLINE int nx_stream_pool_valid(const nx_stream_pool_v1 *pool) {
    return pool && pool->version == NX_STREAM_POOL_ABI && pool->size >= sizeof(*pool) &&
           pool->policy && pool->park;
}

#ifdef __cplusplus
}
#endif
#endif
