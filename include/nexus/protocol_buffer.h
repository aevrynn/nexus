#ifndef NEXUS_PROTOCOL_BUFFER_H
#define NEXUS_PROTOCOL_BUFFER_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#define NX_BUFFER_INLINE inline
#else
#define NX_BUFFER_INLINE static inline
#endif

/* Writable host storage borrowed for one synchronous call. The payload is
   [offset, offset + length). Only offset, length and the bytes may change.
   Never retain or free the storage. Initialize every byte added to the payload.
   Helpers reject malformed ranges without changing the view. */
typedef struct nx_buffer {
    uint8_t *base;
    size_t capacity, offset, length;
} nx_buffer;

NX_BUFFER_INLINE int nx_buffer_valid(const nx_buffer *b) {
    return b && b->base && b->capacity <= PTRDIFF_MAX &&
           b->capacity <= UINTPTR_MAX - (uintptr_t)b->base &&
           b->offset <= b->capacity && b->length <= b->capacity - b->offset;
}

NX_BUFFER_INLINE uint8_t *nx_buffer_data(const nx_buffer *b) {
    return nx_buffer_valid(b) ? b->base + b->offset : NULL;
}

NX_BUFFER_INLINE size_t nx_buffer_headroom(const nx_buffer *b) {
    return nx_buffer_valid(b) ? b->offset : 0;
}

NX_BUFFER_INLINE size_t nx_buffer_tailroom(const nx_buffer *b) {
    return nx_buffer_valid(b) ? b->capacity - b->offset - b->length : 0;
}

/* Return the start of the added span, or NULL if it does not fit. */
NX_BUFFER_INLINE uint8_t *nx_buffer_prepend(nx_buffer *b, size_t count) {
    if (!nx_buffer_valid(b) || count > b->offset) return NULL;
    b->offset -= count;
    b->length += count;
    return b->base + b->offset;
}

NX_BUFFER_INLINE uint8_t *nx_buffer_append(nx_buffer *b, size_t count) {
    if (!nx_buffer_valid(b) || count > b->capacity - b->offset - b->length) return NULL;
    uint8_t *start = b->base + b->offset + b->length;
    b->length += count;
    return start;
}

/* Remove count bytes from the front or back. Return 1 on success, 0 on error. */
NX_BUFFER_INLINE int nx_buffer_consume(nx_buffer *b, size_t count) {
    if (!nx_buffer_valid(b) || count > b->length) return 0;
    b->offset += count;
    b->length -= count;
    return 1;
}

NX_BUFFER_INLINE int nx_buffer_trim(nx_buffer *b, size_t count) {
    if (!nx_buffer_valid(b) || count > b->length) return 0;
    b->length -= count;
    return 1;
}

#define NX_STREAM_ABI 1u
#define NX_STREAM_BLOCK_BYTES 16384u
#define NX_STREAM_MAX_CAPACITY 65536u

/* Optional record receive path. The host assembles one fixed header and
   one nonempty body, then drains all decoded bytes before the next record.
   header sets both exact lengths on success. decode must initialize exactly
   plain_size bytes, authenticating the entire body before returning success.
   Both callbacks return zero on success, nonzero on terminal error. Storage
   is borrowed for the call. EOF is legal only between records. */
#define NX_RECORD_ABI 1u
typedef struct nx_record_v1 {
    uint32_t version, size;
    uint32_t header_bytes, max_body, max_plain;
    int (*header)(void *session, const uint8_t *header, size_t *body_size, size_t *plain_size);
    int (*decode)(void *session, const uint8_t *body, size_t body_size,
                  uint8_t *plain, size_t plain_size);
} nx_record_v1;

NX_BUFFER_INLINE int nx_record_valid(const nx_record_v1 *api) {
    return api && api->version == NX_RECORD_ABI &&
           api->size >= offsetof(nx_record_v1, decode) + sizeof(api->decode) &&
           api->header_bytes && api->max_body && api->header && api->decode
#if PTRDIFF_MAX < UINT32_MAX
           && api->header_bytes <= PTRDIFF_MAX && api->max_body <= PTRDIFF_MAX && api->max_plain <= PTRDIFF_MAX
#endif
           ;
}

typedef struct nx_stream_v1 {
    uint32_t version, size;
    uint32_t headroom, tailroom;
    /* Takes precedence over encode. The host supplies 1..NX_STREAM_BLOCK_BYTES
       bytes per call with exactly the declared headroom and tailroom. Return
       NX_READY (0) after consuming the whole block and setting the view to the
       encoded bytes. Empty output is allowed. Any other status fails the send.
       At half-close the host supplies one empty block with final=1. Use the
       reserved space for any final bytes. Reads may continue after half-close. */
    int (*encode_block)(void *session, nx_buffer *block, int final);
    /* Optional tail, preferred over encode_block. Host supplies immutable
       input and disjoint uninitialized output with capacity equal to
       headroom + length + tailroom. Write a contiguous frame starting at
       output[0], set *written and return NX_READY. Never retain either
       buffer. The final call has length zero and may emit a trailer.
       Return any other status to terminate this direction permanently. */
    int (*encode_into)(void *session, const uint8_t *input, size_t length,
                       uint8_t *output, size_t capacity, size_t *written, int final);
} nx_stream_v1;

NX_BUFFER_INLINE int nx_stream_has_encode_into(const nx_stream_v1 *stream) {
    return stream && stream->version == NX_STREAM_ABI &&
           stream->size >= offsetof(nx_stream_v1, encode_into) + sizeof(stream->encode_into) &&
           stream->encode_into;
}

NX_BUFFER_INLINE int nx_stream_valid(const nx_stream_v1 *stream) {
    const uint32_t space = NX_STREAM_MAX_CAPACITY - NX_STREAM_BLOCK_BYTES;
    return stream && stream->version == NX_STREAM_ABI &&
           stream->size >= offsetof(nx_stream_v1, encode_block) + sizeof(stream->encode_block) &&
           (stream->encode_block || nx_stream_has_encode_into(stream)) &&
           stream->headroom <= space && stream->tailroom <= space - stream->headroom;
}

#undef NX_BUFFER_INLINE
#ifdef __cplusplus
}
#endif
#endif
