#if __has_include(<nexus/protocol_plugin.h>)
#include <nexus/protocol_plugin.h>
#else
#include "../../../../include/nexus/protocol_plugin.h"
#endif

static int valid(uint32_t mode, size_t pad, size_t payload) {
    if (pad > UINT16_MAX || payload > UINT16_MAX) return 0;
    switch (mode) {
    case NX_SNELL_LEGACY: return payload <= 0x3fff && (payload || !pad);
    case NX_SNELL_SHAPED: return 1;
    case NX_SNELL_UNSHAPED:
    case NX_SNELL_RAW: return !pad;
    default: return 0;
    }
}

static int write_header(nx_snell_state *state, uint32_t mode, uint8_t *h, size_t pad, size_t payload) {
    if (!state || !h || state->phase != NX_SNELL_HEADER) return NX_FILTER_STATE;
    if (!valid(mode, pad, payload)) return NX_FILTER_LENGTH;
    h[0] = 4;
    h[1] = h[2] = 0;
    h[3] = (uint8_t)(pad >> 8);
    h[4] = (uint8_t)pad;
    h[5] = (uint8_t)(payload >> 8);
    h[6] = (uint8_t)payload;
    if (mode == NX_SNELL_SHAPED) ++state->sequence;
    if (!payload) state->phase = NX_SNELL_EOF;
    return NX_FILTER_OK;
}

static int read_header(nx_snell_state *state, uint32_t mode, const uint8_t *h) {
    if (!state || !h || state->phase != NX_SNELL_HEADER) return NX_FILTER_STATE;
    const uint16_t pad = (uint16_t)((h[3] << 8) | h[4]);
    const uint16_t payload = (uint16_t)((h[5] << 8) | h[6]);
    state->phase = NX_SNELL_FAILED;
    if (h[0] != 4) return NX_FILTER_VERSION;
    if (!valid(mode, pad, payload) || (mode >= NX_SNELL_UNSHAPED && (h[1] || h[2])))
        return NX_FILTER_LENGTH;
    if (mode == NX_SNELL_SHAPED) ++state->sequence;
    state->padding = pad;
    state->payload = payload;
    state->body_size = (uint32_t)pad + payload + (payload && mode != NX_SNELL_RAW ? 16u : 0u);
    state->phase = state->body_size ? NX_SNELL_BODY : NX_SNELL_EOF;
    return NX_FILTER_OK;
}

static int finish(nx_snell_state *state, size_t size) {
    if (!state || state->phase != NX_SNELL_BODY) return NX_FILTER_STATE;
    if (size != state->body_size) return NX_FILTER_LENGTH;
    state->phase = state->payload ? NX_SNELL_HEADER : NX_SNELL_EOF;
    state->body_size = 0;
    return NX_FILTER_OK;
}

static int resume(nx_snell_state *state) {
    if (!state || state->phase != NX_SNELL_EOF) return NX_FILTER_STATE;
    state->phase = NX_SNELL_HEADER;
    return NX_FILTER_OK;
}

#ifdef NEXUS_PROTOCOL_MODULES
extern const nx_resource_v1 nx_snell_resource;
#endif
#ifdef NEXUS_BUILTIN_CODECS
const nx_protocol_v3 *nx_builtin_snell(void) {
#else
NX_PROTOCOL_EXPORT const nx_protocol_v3 *nexus_protocol(void) {
#endif
    static const nx_snell_filter ops = { write_header, read_header, finish, resume };
    static const nx_filter_v1 filter = { NX_FILTER_ABI, sizeof(nx_filter_v1), "snell", &ops, NULL };
    static const nx_protocol_v3 api = {
#ifdef NEXUS_PROTOCOL_MODULES
        .resource = &nx_snell_resource,
#endif
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3),
        .capabilities = NX_FILTER_CODEC | NX_INBOUND | NX_OUTBOUND,
        .filter = &filter
    };
    return &api;
}
