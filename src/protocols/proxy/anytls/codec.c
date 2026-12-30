#if __has_include(<nexus/protocol_plugin.h>)
#include <nexus/protocol_plugin.h>
#else
#include "../../../../include/nexus/protocol_plugin.h"
#endif
#include <string.h>

enum { HEADER = 7, PUSH = 2 };

static int read_header(const uint8_t *in, size_t len, nx_mux_frame *frame) {
    if (!frame || (!in && len)) return NX_MUX_INVALID;
    if (len < HEADER) return NX_READ;
    frame->command = in[0];
    frame->stream = ((uint32_t)in[1] << 24) | ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 8) | in[4];
    frame->length = (uint16_t)((in[5] << 8) | in[6]);
    return NX_READY;
}

static int write_header(const nx_mux_frame *frame, uint8_t *out, size_t capacity) {
    if (!frame || !out || capacity < HEADER) return NX_MUX_INVALID;
    out[0] = frame->command;
    out[1] = (uint8_t)(frame->stream >> 24);
    out[2] = (uint8_t)(frame->stream >> 16);
    out[3] = (uint8_t)(frame->stream >> 8);
    out[4] = (uint8_t)frame->stream;
    out[5] = (uint8_t)(frame->length >> 8);
    out[6] = (uint8_t)frame->length;
    return NX_READY;
}

static int pack(uint32_t id, const uint8_t *in, size_t len, uint8_t *out, size_t cap, size_t *written) {
    if (!id || !in || !out || !len || !written || cap > PTRDIFF_MAX || len > cap ||
        (len - 1) / UINT16_MAX + 1 > (cap - len) / HEADER) return NX_MUX_INVALID;
    size_t pos = 0;
    while (len) {
        const uint16_t n = len > UINT16_MAX ? UINT16_MAX : (uint16_t)len;
        const nx_mux_frame frame = {id, n, PUSH};
        write_header(&frame, out + pos, HEADER);
        memcpy(out + pos + HEADER, in, n);
        pos += HEADER + n;
        in += n;
        len -= n;
    }
    *written = pos;
    return NX_READY;
}

static int admit(nx_mux_state *s, size_t limit, uint32_t id) {
    if (!s) return NX_MUX_INVALID;
    if (s->closed) return NX_MUX_CLOSED;
    if (!id) {
        if (s->highest == UINT32_MAX) return NX_MUX_EXHAUSTED;
        id = s->highest + 1;
    } else if (id <= s->highest) return NX_MUX_DUPLICATE;
    if ((limit && s->active >= limit) || s->active == SIZE_MAX) return NX_MUX_FULL;
    s->highest = id;
    ++s->active;
    return NX_READY;
}

static int release(nx_mux_state *s) {
    if (!s || !s->active) return NX_MUX_INVALID;
    --s->active;
    return NX_READY;
}

#ifdef NEXUS_BUILTIN_CODECS
const nx_protocol_v3 *nx_builtin_anytls(void) {
#else
NX_PROTOCOL_EXPORT const nx_protocol_v3 *nexus_protocol(void) {
#endif
    static const nx_mux_frames_v1 frames = {
        sizeof(nx_mux_frames_v1), HEADER, UINT16_MAX, read_header, write_header, pack, admit, release
    };
    static const nx_mux_v1 codec = {NX_MUX_ABI, sizeof(nx_mux_v1), "anytls", &frames, NULL};
    static const nx_protocol_v3 api = {
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3),
        .capabilities = NX_MUX_CODEC | NX_INBOUND | NX_OUTBOUND, .mux = &codec
    };
    return &api;
}
