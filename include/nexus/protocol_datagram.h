#ifndef NEXUS_PROTOCOL_DATAGRAM_H
#define NEXUS_PROTOCOL_DATAGRAM_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#ifdef __cplusplus
extern "C" {
#endif

#define NX_DATAGRAM_ABI 1u

/* Unconnected UoT. All pointers borrow one frame. Family 0 is a domain,
   4 and 6 are binary IP addresses. Port is in host byte order. */
typedef struct nx_uot_view {
    const uint8_t *address, *payload;
    size_t address_size, payload_size;
    uint16_t port;
    uint8_t family;
} nx_uot_view;

#ifdef __cplusplus
#define NX_UOT_INLINE inline
#else
#define NX_UOT_INLINE static inline
#endif

/* Return the first frame's byte count, zero for incomplete input, or -1
   for malformed input. Leave the output unchanged on failure. */
NX_UOT_INLINE int nx_uot_read(const uint8_t *src, size_t size, nx_uot_view *out) {
    if (!out || (!src && size)) return -1;
    if (!size) return 0;
    size_t pos = 1, n;
    uint8_t family;
    switch (*src) {
    case 0: family = 4; n = 4; break;
    case 1: family = 6; n = 16; break;
    case 2:
        if (size < 2) return 0;
        family = 0;
        n = src[pos++];
        if (!n) return -1;
        break;
    default: return -1;
    }
    const size_t header = pos + n + 4;
    if (size < header) return 0;
    const size_t length = (size_t)src[header-2] * 256 + src[header-1];
    if (size - header < length) return 0;
    const uint16_t port = (uint16_t)((src[header-4] << 8) | src[header-3]);
    const nx_uot_view frame = {src + pos, src + header, n, length, port, family};
    *out = frame;
    return (int)(header + length);
}

NX_UOT_INLINE size_t nx_uot_size(const nx_uot_view *v) {
    if (!v || !v->address || v->payload_size > UINT16_MAX ||
        (v->payload_size && !v->payload)) return 0;
    switch (v->family) {
    case 0: if (!v->address_size || v->address_size > 255) return 0; break;
    case 4: if (v->address_size != 4) return 0; break;
    case 6: if (v->address_size != 16) return 0; break;
    default: return 0;
    }
    return (v->family ? 5u : 6u) + v->address_size + v->payload_size;
}

/* Write one frame into non-overlapping storage. Return zero without
   modifying storage if invalid or too large for the available space. */
NX_UOT_INLINE size_t nx_uot_write(const nx_uot_view *v, uint8_t *dst, size_t capacity) {
    const size_t size = nx_uot_size(v);
    if (!size || !dst || size > capacity) return 0;
    size_t pos = 0;
    dst[pos++] = v->family == 4 ? 0 : v->family == 6 ? 1 : 2;
    if (!v->family) dst[pos++] = (uint8_t)v->address_size;
    memcpy(dst + pos, v->address, v->address_size);
    pos += v->address_size;
    dst[pos++] = (uint8_t)(v->port >> 8);
    dst[pos++] = (uint8_t)v->port;
    dst[pos++] = (uint8_t)(v->payload_size >> 8);
    dst[pos++] = (uint8_t)v->payload_size;
    if (v->payload_size) memcpy(dst + pos, v->payload, v->payload_size);
    return size;
}
#undef NX_UOT_INLINE

/* One complete raw IPv4 or IPv6 packet. The host owns both the views and
   their bytes. Do not modify them or retain them after the callback. */
typedef struct nx_datagram_view {
    const uint8_t *data;
    size_t length;
} nx_datagram_view;

/* Optional extension of the NX_ENDPOINT data path. The endpoint still
   provides send for individual packets and receive_batch for ingress.
   The version and size fields describe this table, not the enclosing ABI. */
typedef struct nx_datagram_v1 {
    uint32_t version, size;
    /* Nonblocking. All packets belong to one worker and network revision.
       count is positive, length is 1..MTU. Return the accepted prefix length
       in [0,count]. Leave the rest untouched for retry. A stale revision or
       a full queue accepts zero packets. A negative result means permanent
       failure with no packets accepted. Never re-enter host packet I/O. */
    int (*send_batch)(void *configuration, uint32_t worker_id, uint64_t revision,
                      const nx_datagram_view *packets, size_t count);
} nx_datagram_v1;

#ifdef __cplusplus
}
#endif
#endif
