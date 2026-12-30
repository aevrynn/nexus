#if __has_include(<nexus/protocol_plugin.h>)
#include <nexus/protocol_plugin.h>
#else
#include "../../../../include/nexus/protocol_plugin.h"
#endif
#include <string.h>

static int write_records(void *ctx, nx_shadowtls_sign sign, const uint8_t *in, size_t size,
                         uint8_t *out, size_t capacity) {
    if (!ctx || !sign || (size && (!in || !out))) return NX_FILTER_STATE;
    if (size > capacity || (size && 1 + (size - 1) / 16384 > (capacity - size) / 9))
        return NX_FILTER_LENGTH;
    while (size) {
        size_t n = size > 16384 ? 16384 : size;
        out[0] = 23;
        out[1] = out[2] = 3;
        out[3] = (uint8_t)((4 + n) >> 8);
        out[4] = (uint8_t)(4 + n);
        if (sign(ctx, in, n, out + 5)) return NX_FILTER_AUTH;
        memcpy(out + 9, in, n);
        out += n + 9;
        in += n;
        size -= n;
    }
    return NX_FILTER_OK;
}

static int read_record(void *ctx, void *ignore, nx_shadowtls_verify verify,
                       const uint8_t *record, size_t size, int cutover) {
    if (!ctx || !verify || !record) return NX_FILTER_STATE;
    const int invalid = cutover ? NX_FILTER_IGNORE : NX_FILTER_LENGTH;
    if (size < 5 || size > 18437 || size - 5 != (size_t)((record[3] << 8) | record[4])) return invalid;
    if (record[0] == 21) return cutover ? NX_FILTER_IGNORE : NX_FILTER_CLOSED;
    if (record[0] != 23 || record[1] != 3 || record[2] != 3 || size < 9 || (cutover && size == 9))
        return invalid;
    const uint8_t *tag = record + 5, *payload = record + 9;
    if (!cutover && ignore && !verify(ignore, payload, size - 9, tag, 0)) return NX_FILTER_IGNORE;
    if (verify(ctx, payload, size - 9, tag, 1)) return cutover ? NX_FILTER_IGNORE : NX_FILTER_AUTH;
    return NX_FILTER_OK;
}

#ifdef NEXUS_BUILTIN_CODECS
const nx_protocol_v3 *nx_builtin_shadowtls(void) {
#else
NX_PROTOCOL_EXPORT const nx_protocol_v3 *nexus_protocol(void) {
#endif
    static const nx_shadowtls_filter ops = { write_records, read_record };
    static const nx_filter_v1 filter = { NX_FILTER_ABI, sizeof(nx_filter_v1), "shadowtls", NULL, &ops, NULL, NULL };
    static const nx_protocol_v3 api = {
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3),
        .capabilities = NX_FILTER_CODEC | NX_INBOUND | NX_OUTBOUND,
        .filter = &filter
    };
    return &api;
}
