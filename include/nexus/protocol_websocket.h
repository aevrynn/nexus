#ifndef NEXUS_PROTOCOL_WEBSOCKET_H
#define NEXUS_PROTOCOL_WEBSOCKET_H
#include "protocol_plugin.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NX_WEBSOCKET_EXTENSION "nexus.websocket"
#define NX_WEBSOCKET_ABI 3u
#define NX_WEBSOCKET_PREFIX 14u
#define NX_WEBSOCKET_CONTINUATION 0u
#define NX_WEBSOCKET_TEXT 1u
#define NX_WEBSOCKET_BINARY 2u
#define NX_WEBSOCKET_CLOSE 8u
#define NX_WEBSOCKET_PING 9u
#define NX_WEBSOCKET_PONG 10u
#define NX_WEBSOCKET_CLIENT      1u
#define NX_WEBSOCKET_FRAGMENTED  2u
#define NX_WEBSOCKET_ACCEPT_TEXT 4u
#define NX_WEBSOCKET_STREAM_FIN  8u
#define NX_WEBSOCKET_PAYLOAD     1u
#define NX_WEBSOCKET_END_INPUT   2u
#define NX_WEBSOCKET_REPLY_CLOSE 3u
#define NX_WEBSOCKET_REPLY_PONG  4u
#define NX_WEBSOCKET_IGNORE      5u

typedef struct nx_websocket_frame {
    uint64_t payload;
    size_t prefix;
    uint8_t mask[4];
    uint8_t action, opcode, final, masked;
} nx_websocket_frame;

typedef struct nx_websocket_v3 {
    uint32_t version, size;
    /* Return 0 for a complete header, 1 for more bytes, -1 for an invalid
       header, or -2 when the payload exceeds max_payload.
       On incomplete input prefix is the minimum total to retry with.
       On success action describes how to deliver or reply to this frame.
       The caller passes the previous fragmentation state in flags. */
    int (*inspect)(const uint8_t *input, size_t size, uint32_t flags, size_t max_payload, nx_websocket_frame *frame);
    /* Mask is supplied by the host for client frames, and NULL for server
       frames. Output has exactly NX_WEBSOCKET_PREFIX writable bytes. */
    size_t (*prefix)(uint8_t opcode, size_t payload, const uint8_t *mask, uint8_t *output);
    /* Transform one payload slice, either in place or into disjoint storage.
       Offset is from the start of this frame's payload. */
    void (*mask)(uint8_t *output, const uint8_t *input, size_t length, const uint8_t key[4], uint64_t offset);
    int (*valid_close)(const uint8_t *payload, size_t length);
} nx_websocket_v3;

NX_SDK_INLINE const nx_websocket_v3 *nx_protocol_websocket(const nx_protocol_v4 *api) {
    return (const nx_websocket_v3 *)nx_protocol_extension(api, NX_WEBSOCKET_EXTENSION, NX_WEBSOCKET_ABI);
}
NX_SDK_INLINE int nx_websocket_valid(const nx_websocket_v3 *api) {
    return api && api->version == NX_WEBSOCKET_ABI && api->size >= sizeof(*api) &&
        api->inspect && api->prefix && api->mask && api->valid_close;
}

#ifdef __cplusplus
}
#endif
#endif
