/* Standalone C11 request codec. Only the public SDK and libc are required. */
#if __has_include(<nexus/protocol_plugin.h>)
#include <nexus/protocol_plugin.h>
#else
#include "../../../../include/nexus/protocol_plugin.h"
#endif
#include <string.h>

enum { KEY_BYTES = 56, MAX_HEADER = 320 };

static int derive(nx_sha224 digest, const uint8_t *password, size_t length, uint8_t *key) {
    static const char hex[] = "0123456789abcdef";
    uint8_t hash[28];
    if (!digest || !password || !length || length > 4096 || !key) return NX_REQUEST_BAD_KEY;
    int status = digest(password, length, hash);
    for (size_t i = 0; i < sizeof(hash); ++i) {
        if (!status) {
            key[2*i] = (uint8_t)hex[hash[i] >> 4];
            key[2*i+1] = (uint8_t)hex[hash[i] & 15];
        }
        ((volatile uint8_t *)hash)[i] = 0;
    }
    return status ? NX_REQUEST_BAD_KEY : NX_READY;
}

static int valid_key(const uint8_t *key, size_t length) {
    for (size_t i = 0; i < length; ++i) {
        const uint8_t c = key[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

static int valid_name(const uint8_t *name, size_t length) {
    if (!length) return 0;
    for (size_t i = 0; i < length; ++i)
        if (name[i] < 33 || name[i] > 126) return 0;
    return 1;
}

static int write_request(const uint8_t *key, const nx_destination *d,
                         uint8_t *out, size_t capacity, size_t *used) {
    if (!key || !valid_key(key, KEY_BYTES)) return NX_REQUEST_BAD_KEY;
    if (!d || (d->network != NX_TCP && d->network != NX_UDP)) return NX_REQUEST_BAD_COMMAND;
    if (d->network == NX_TCP && !d->port) return NX_REQUEST_BAD_ADDRESS;
    uint8_t tag;
    if (d->family == 4 && d->length == 4) tag = 1;
    else if (d->family == 6 && d->length == 16) tag = 4;
    else if (!d->family && valid_name(d->host, d->length)) tag = 3;
    else return NX_REQUEST_BAD_ADDRESS;
    if (!out || !used || capacity < 64u + d->length + (tag == 3)) return NX_REQUEST_NO_SPACE;
    memcpy(out, key, KEY_BYTES);
    out[56] = '\r';
    out[57] = '\n';
    out[58] = d->network == NX_TCP ? 1 : 3;
    out[59] = tag;
    size_t i = 60;
    if (tag == 3) out[i++] = d->length;
    memcpy(out + i, d->host, d->length);
    i += d->length;
    out[i++] = (uint8_t)(d->port >> 8);
    out[i++] = (uint8_t)d->port;
    out[i++] = '\r';
    out[i++] = '\n';
    *used = i;
    return NX_READY;
}

static int read_request(const uint8_t *in, size_t n, nx_destination *d,
                        const uint8_t **key, size_t *used) {
    if ((!in && n) || !d || !key || !used) return NX_REQUEST_BAD_FRAME;
    if (!valid_key(in, n < KEY_BYTES ? n : KEY_BYTES)) return NX_REQUEST_BAD_KEY;
    if (n < 57) return NX_READ;
    if (in[56] != '\r' || (n >= 58 && in[57] != '\n')) return NX_REQUEST_BAD_FRAME;
    if (n < 59) return NX_READ;
    if (in[58] != 1 && in[58] != 3) return NX_REQUEST_BAD_COMMAND;
    if (n < 60) return NX_READ;
    size_t i = 60;
    uint8_t family, length;
    switch (in[59]) {
    case 1: family = 4; length = 4; break;
    case 4: family = 6; length = 16; break;
    case 3:
        if (n == 60) return NX_READ;
        family = 0;
        length = in[i++];
        if (!length) return NX_REQUEST_BAD_ADDRESS;
        break;
    default: return NX_REQUEST_BAD_ADDRESS;
    }
    const size_t end = i + length;
    if (n < end + 2) return NX_READ;
    const uint16_t port = (uint16_t)((in[end] << 8) | in[end+1]);
    if ((!port && in[58] == 1) || (!family && !valid_name(in+i, length))) return NX_REQUEST_BAD_ADDRESS;
    if (n < end + 4) return NX_READ;
    if (in[end+2] != '\r' || in[end+3] != '\n') return NX_REQUEST_BAD_FRAME;
    d->network = in[58] == 1 ? NX_TCP : NX_UDP;
    d->family = family;
    d->length = length;
    d->port = port;
    memcpy(d->host, in+i, length);
    *key = in;
    *used = end + 4;
    return NX_READY;
}

#if defined(NEXUS_BUILTIN_CODECS) && !defined(NEXUS_PROTOCOL_MODULES)
const nx_protocol_v3 *nx_builtin_trojan(void) {
#else
NX_PROTOCOL_EXPORT const nx_protocol_v3 *nexus_protocol(void) {
#endif
    static const nx_request_v1 codec = {
        NX_REQUEST_ABI, sizeof(nx_request_v1), "trojan", KEY_BYTES, MAX_HEADER, derive, write_request, read_request
    };
    static const nx_protocol_v3 api = {
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3),
        .capabilities = NX_REQUEST_CODEC | NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS | NX_SOCKS_ADDRESS | NX_TRAILING_CRLF,
        .request = &codec
    };
    return &api;
}
