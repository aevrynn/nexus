#if __has_include(<nexus/protocol_plugin.h>)
#include <nexus/protocol_plugin.h>
#else
#include "../../../../include/nexus/protocol_plugin.h"
#endif

#include <string.h>

static int read_request(const uint8_t *in, size_t size, nx_snell_request *out, size_t *consumed) {
    if (!out || !consumed || (!in && size)) return NX_SNELL_INVALID;
    if (size < 3) return NX_SNELL_MORE;
    if (in[0] != 1) return NX_FILTER_VERSION;
    const uint8_t cmd = in[1];
    if (cmd != 0 && cmd != 1 && cmd != 5 && cmd != 6) return NX_SNELL_INVALID;
    size_t pos = 3u + in[2];
    if (size < pos) return NX_SNELL_MORE;
    nx_snell_request req = {.client_id = in + 3, .client_size = in[2], .command = cmd};
    if (cmd == 1 || cmd == 5) {
        if (size == pos) return NX_SNELL_MORE;
        req.host_size = in[pos++];
        if (!req.host_size) return NX_SNELL_INVALID;
        if (size - pos < req.host_size + 2) return NX_SNELL_MORE;
        req.host = in + pos;
        pos += req.host_size;
        req.port = (uint16_t)((in[pos] << 8) | in[pos + 1]);
        if (!req.port) return NX_SNELL_INVALID;
        pos += 2;
    }
    *out = req;
    *consumed = pos;
    return NX_FILTER_OK;
}

static int write_request(const nx_snell_request *r, uint8_t *out, size_t cap, size_t *written) {
    if (!r || !out || !written || r->client_size > 255 || (r->client_size && !r->client_id))
        return NX_SNELL_INVALID;
    const int connect = r->command == 1 || r->command == 5;
    if (connect ? (!r->host || !r->host_size || r->host_size > 255 || !r->port)
                : (r->command != 0 && r->command != 6)) return NX_SNELL_INVALID;
    size_t pos = 3 + r->client_size;
    if (cap < pos + (connect ? 3 + r->host_size : 0)) return NX_FILTER_LENGTH;
    out[0] = 1;
    out[1] = r->command;
    out[2] = (uint8_t)r->client_size;
    if (r->client_size) memcpy(out + 3, r->client_id, r->client_size);
    if (connect) {
        out[pos++] = (uint8_t)r->host_size;
        memcpy(out + pos, r->host, r->host_size);
        pos += r->host_size;
        out[pos++] = (uint8_t)(r->port >> 8);
        out[pos++] = (uint8_t)r->port;
    }
    *written = pos;
    return NX_FILTER_OK;
}

static int read_packet(const uint8_t *in, size_t size, int request, nx_snell_packet *out) {
    if (!in || !out || (request != 0 && request != 1)) return NX_SNELL_INVALID;
    if (!size || size > UINT16_MAX) return NX_FILTER_LENGTH;
    size_t pos = 0;
    if (request && in[pos++] != 1) return NX_SNELL_INVALID;
    if (pos == size) return NX_FILTER_LENGTH;
    uint8_t family = 0;
    size_t length;
    if (request && in[pos]) {
        length = in[pos++];
    } else {
        if (request && ++pos == size) return NX_FILTER_LENGTH;
        family = in[pos++];
        if (family != 4 && family != 6) return NX_SNELL_INVALID;
        length = family == 4 ? 4 : 16;
    }
    if (size - pos < length + 2) return NX_FILTER_LENGTH;
    const uint8_t *address = in + pos;
    pos += length;
    uint16_t port = (uint16_t)((in[pos] << 8) | in[pos + 1]);
    if (!port) return NX_SNELL_INVALID;
    pos += 2;
    *out = (nx_snell_packet){address, in + pos, length, size - pos, port, family};
    return NX_FILTER_OK;
}

static int write_packet(const nx_snell_packet *p, int request, uint8_t *out, size_t cap, size_t *written) {
    if (!p || !out || !written || (request != 0 && request != 1) ||
        !p->address || !p->port || (p->payload_size && !p->payload)) return NX_SNELL_INVALID;
    size_t n = p->address_size;
    switch (p->family) {
    case 0: if (!request || !n || n > 255) return NX_SNELL_INVALID; break;
    case 4: if (n != 4) return NX_SNELL_INVALID; break;
    case 6: if (n != 16) return NX_SNELL_INVALID; break;
    default: return NX_SNELL_INVALID;
    }
    size_t header = n + (request ? (p->family ? 5u : 4u) : 3u);
    if (cap < header || p->payload_size > cap - header || p->payload_size > UINT16_MAX - header)
        return NX_FILTER_LENGTH;
    size_t pos = 0;
    if (request) {
        out[pos++] = 1;
        out[pos++] = p->family ? 0 : (uint8_t)n;
    }
    if (p->family) out[pos++] = p->family;
    memcpy(out + pos, p->address, n);
    pos += n;
    out[pos++] = (uint8_t)(p->port >> 8);
    out[pos++] = (uint8_t)p->port;
    if (p->payload_size) memcpy(out + pos, p->payload, p->payload_size);
    *written = pos + p->payload_size;
    return NX_FILTER_OK;
}

static int read_reply(const uint8_t *in, size_t n, uint8_t *kind, uint8_t *code,
                      const uint8_t **body, size_t *length) {
    if (!in || !n || !kind || !code || !body || !length) return NX_SNELL_INVALID;
    if (*in == 2) {
        if (n < 3 || n != 3u + in[2]) return NX_FILTER_LENGTH;
    } else if (*in) return NX_SNELL_INVALID;
    const size_t header = *in ? 3 : 1;
    *kind = *in;
    *code = *in ? in[1] : 0;
    *body = in + header;
    *length = n - header;
    return NX_FILTER_OK;
}

static int write_reply(uint8_t kind, uint8_t code, const uint8_t *body, size_t n,
                       uint8_t *out, size_t cap, size_t *written) {
    if (!out || !written || (n && !body) || (kind != 0 && kind != 2) || (!kind && code))
        return NX_SNELL_INVALID;
    const size_t header = kind ? 3 : 1;
    if ((kind && n > 255) || cap < header || n > cap - header) return NX_FILTER_LENGTH;
    out[0] = kind;
    if (kind) { out[1] = code; out[2] = (uint8_t)n; }
    if (n) memcpy(out + header, body, n);
    *written = header + n;
    return NX_FILTER_OK;
}

static int visible(const char *s, size_t limit) {
    if (!s) return 1;
    for (; *s; ++s) {
        if (!limit || (unsigned char)*s <= 32 || (unsigned char)*s >= 127) return 0;
        --limit;
    }
    return 1;
}

static const char *prepare(const nx_snell_options *o, nx_snell_plan *out) {
    if (!o || o->version != NX_SNELL_PLAN_ABI || o->size < sizeof(*o) ||
        !out || out->version != NX_SNELL_PLAN_ABI || out->size < sizeof(*out))
        return "invalid Snell plan ABI";
    if (!o->psk_file || !*o->psk_file || (o->user_file && !*o->user_file))
        return "invalid Snell credential path";
    if (o->obfs > NX_SNELL_OBFS_TLS ||
        (o->wire_version == 6 && o->obfs != NX_SNELL_OBFS_NONE))
        return "invalid Snell obfs options";
    if (o->wire_version == 6 ? (o->framing < NX_SNELL_SHAPED || o->framing > NX_SNELL_RAW)
                             : o->framing != NX_SNELL_LEGACY)
        return "invalid Snell framing";
    uint32_t cap = 0, ping = 0;
    if (o->direction == NX_OUTBOUND) {
        if (o->wire_version != 4 && o->wire_version != 6)
            return "Snell outbound requires version 4 or 6";
        if (!o->host || !*o->host || !visible(o->host, 253) || !o->port ||
            !o->timeout_ms || o->timeout_ms > 3600000 || o->user_count ||
            o->fast_open > 1 || o->reuse > 1 || o->has_bootstrap > 1)
            return "invalid Snell dial options";
        if ((o->obfs_host && *o->obfs_host && !o->obfs) ||
            (o->obfs_uri && *o->obfs_uri && (o->obfs != NX_SNELL_OBFS_HTTP || *o->obfs_uri != '/')) ||
            !visible(o->obfs_host, 253) || !visible(o->obfs_uri, 1024))
            return "invalid Snell obfs options";
    } else if (o->direction == NX_INBOUND) {
        if (o->wire_version != 5 && o->wire_version != 6)
            return "unsupported Snell inbound version (expected 5 or 6)";
        if (o->reuse || o->fast_open) return "invalid Snell listener dial policy";
        if (!o->replay_seconds || o->replay_seconds > 86400)
            return "invalid Snell replay window";
        if (o->has_capacity > 1 || (o->has_capacity && o->capacity &&
            (o->capacity < 16 || o->capacity > UINT32_MAX / 2)))
            return "invalid Snell replay cache capacity";
        if (o->user_count && (!o->users || o->user_file))
            return "invalid Snell users list";
        for (size_t i = 0; i < o->user_count; ++i)
            if (!o->users[i].name || !o->users[i].user_file || !*o->users[i].user_file)
                return "invalid Snell user";
        cap = o->has_capacity ? (uint32_t)o->capacity : 262144u;
        ping = !cap ? 0 : cap < 64 ? 16 : cap / 4;
    } else return "invalid Snell direction";
    out->framing = o->framing;
    out->obfs = o->obfs;
    out->replay_capacity = cap;
    out->ping_capacity = ping;
    out->stream = o->reuse ? (nx_stream_policy){10, 180000} : (nx_stream_policy){0, 0};
    return NULL;
}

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
    static const nx_snell_wire_v1 wire = {
        NX_SNELL_WIRE_ABI, sizeof(nx_snell_wire_v1), read_request, write_request, read_packet, write_packet,
        read_reply, write_reply
    };
    static const nx_filter_v1 filter = { NX_FILTER_ABI, sizeof(nx_filter_v1), "snell", &ops, NULL, prepare, &wire };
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
