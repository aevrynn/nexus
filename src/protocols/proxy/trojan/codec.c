/* Standalone C11 connected request transport. Only the public SDK and libc are required. */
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

static int read_prefix(const uint8_t *in, size_t n, size_t checked, nx_destination *d,
                        const uint8_t **key, size_t *used) {
    if ((!in && n) || !d || !key || !used) return NX_REQUEST_BAD_FRAME;
    const size_t available = n < KEY_BYTES ? n : KEY_BYTES;
    if (checked > available) return NX_REQUEST_BAD_FRAME;
    if (available > checked && !valid_key(in + checked, available - checked)) return NX_REQUEST_BAD_KEY;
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

static int read_request(const uint8_t *in, size_t n, nx_destination *d,
                        const uint8_t **key, size_t *used) {
    return read_prefix(in, n, 0, d, key, used);
}

enum { ACCEPT_PREFIX = 1, EMIT_REQUEST, WAIT_SENT, COMPLETE, INTERRUPTED };

static void *open_request(const void *config, uint32_t role, const nx_destination *target,
                          uint64_t deadline_ms) {
    const nx_request_open_v1 *binding = config;
    if (!binding || binding->version != NX_REQUEST_OPEN_ABI || binding->size < sizeof(*binding) ||
        !binding->exchange || !deadline_ms) return NULL;
    nx_request_exchange *s = binding->exchange;
    if (s->phase || s->consumed || s->key_offset) return NULL;
    if (role == NX_OUTBOUND && target && s->key && s->key_size == KEY_BYTES)
        s->phase = EMIT_REQUEST;
    else if (role == NX_INBOUND && !target && !s->key && !s->key_size)
        s->phase = ACCEPT_PREFIX;
    else return NULL;
    return s;
}

static int handshake(void *state, nx_destination *d, uint8_t *buffer,
                     size_t capacity, size_t received, size_t *count) {
    nx_request_exchange *s = state;
    if (!s || !count || !d || !buffer || received > capacity) return NX_REQUEST_BAD_FRAME;
    *count = 0;
    switch (s->phase) {
    case EMIT_REQUEST: {
        if (received) return NX_REQUEST_BAD_FRAME;
        int rc = write_request(s->key, d, buffer, capacity, count);
        if (rc != NX_READY) return rc;
        s->phase = WAIT_SENT;
        return NX_WRITE;
    }
    case WAIT_SENT:
        if (received) return NX_REQUEST_BAD_FRAME;
        s->phase = COMPLETE;
        return NX_READY;
    case ACCEPT_PREFIX: {
        const uint8_t *key;
        size_t used;
        /* The host preserves previously inspected bytes on NX_READ_PREFIX. */
        int rc = read_prefix(buffer, received, s->consumed, d, &key, &used);
        if (rc == NX_READ) {
            if (received >= capacity || received >= MAX_HEADER) return NX_REQUEST_NO_SPACE;
            s->consumed = received < KEY_BYTES ? received : KEY_BYTES;
            *count = capacity;
            return NX_READ_PREFIX;
        }
        if (rc != NX_READY) return rc;
        s->key_offset = (size_t)(key - buffer);
        s->consumed = used;
        s->phase = COMPLETE;
        return NX_READY;
    }
    default: return NX_REQUEST_BAD_FRAME;
    }
}

static void interrupt_request(void *state) {
    ((nx_request_exchange *)state)->phase = INTERRUPTED;
}

static void destroy_request(void *state) {
    nx_request_exchange *s = state;
    *s = (nx_request_exchange){0};
}

#ifdef NEXUS_BUILTIN_CODECS
const nx_protocol_v3 *nx_builtin_trojan(void) {
#else
NX_PROTOCOL_EXPORT const nx_protocol_v3 *nexus_protocol(void) {
#endif
    static const nx_request_v1 codec = {
        NX_REQUEST_ABI, sizeof(nx_request_v1), "trojan", KEY_BYTES, MAX_HEADER, derive, write_request, read_request
    };
    static const nx_transport_v1 transport = {
        NX_TRANSPORT_ABI, sizeof(nx_transport_v1), open_request, destroy_request, interrupt_request, NULL
    };
    static const nx_protocol_v3 api = {
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3),
        .capabilities = NX_REQUEST_TRANSPORT | NX_REQUEST_CODEC | NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS | NX_SOCKS_ADDRESS | NX_TRAILING_CRLF,
        .request = &codec, .transport = &transport, .handshake = handshake
    };
    return &api;
}
