#if __has_include(<nexus/protocol_plugin.h>)
#include <nexus/protocol_plugin.h>
#else
#include "../../../../include/nexus/protocol_plugin.h"
#endif
#include <string.h>

enum { KEY = 16, HEADER = 533 };
static const char flow[] = "xtls-rprx-vision";
static const char packetaddr[] = "sp.packet-addr.v2fly.arpa";

static int valid_address(uint8_t family, const uint8_t *s, size_t n) {
    if (!s || !n || n > 255) return 0;
    if (family) return (family == 4 && n == 4) || (family == 6 && n == 16);
    for (size_t i = 0; i < n; ++i) {
        uint8_t c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_')) return 0;
    }
    return 1;
}

static int valid_port(const nx_mux_request *r) {
    return r->port || (r->flags == NX_MUX_UDP && !r->family && r->length == sizeof(packetaddr)-1 &&
                       r->address && !memcmp(r->address, packetaddr, sizeof(packetaddr)-1));
}

static int write_request(const nx_mux_request *r, uint8_t *out, size_t cap, size_t *used) {
    if (!r || !r->key || !out || !used) return NX_MUX_INVALID;
    const int vision = (r->flags & NX_MUX_VISION) != 0;
    const uint32_t cmd = r->flags & ~NX_MUX_VISION;
    if (cmd != NX_MUX_TCP && cmd != NX_MUX_OPEN && !(cmd == NX_MUX_UDP && !vision))
        return NX_MUX_UNSUPPORTED;
    const size_t addon = vision ? sizeof(flow)+1 : 0;
    size_t total = 19 + addon;
    if (cmd != NX_MUX_OPEN) {
        if (!valid_port(r)) return NX_MUX_PORT;
        if (!valid_address(r->family, r->address, r->length)) return NX_MUX_INVALID;
        total += 3 + (!r->family) + r->length;
    } else if (r->length || r->port || r->family) return NX_MUX_INVALID;
    if (cap < total) return NX_MUX_INVALID;
    out[0] = 0;
    memcpy(out + 1, r->key, KEY);
    out[17] = (uint8_t)addon;
    if (vision) {
        out[18] = 0x0a;
        out[19] = sizeof(flow)-1;
        memcpy(out + 20, flow, sizeof(flow)-1);
    }
    size_t pos = 18 + addon;
    out[pos++] = cmd == NX_MUX_OPEN ? 3 : (uint8_t)cmd;
    if (cmd != NX_MUX_OPEN) {
        out[pos++] = (uint8_t)(r->port >> 8);
        out[pos++] = (uint8_t)r->port;
        out[pos++] = r->family == 4 ? 1 : r->family == 6 ? 3 : 2;
        if (!r->family) out[pos++] = (uint8_t)r->length;
        memcpy(out + pos, r->address, r->length);
    }
    *used = total;
    return NX_READY;
}

static int varint(const uint8_t *in, size_t len, size_t *pos, uint64_t *v) {
    *v = 0;
    for (unsigned i = 0; i < 10 && *pos < len; ++i) {
        uint8_t b = in[(*pos)++];
        if (i == 9 && b > 1) return 0;
        *v |= (uint64_t)(b & 127) << (7*i);
        if (!(b & 128)) return 1;
    }
    return 0;
}

static int check_flow(const uint8_t *in, size_t n) {
    int match = 0;
    for (size_t pos = 0; pos < n;) {
        uint64_t key, value;
        if (!varint(in, n, &pos, &key) || !(key >> 3) || (key >> 3) > 0x1fffffff) return NX_MUX_INVALID;
        const uint64_t field = key >> 3, wire = key & 7;
        if (field <= 2 && wire != 2) return NX_MUX_INVALID;
        if (wire == 0) {
            if (!varint(in, n, &pos, &value)) return NX_MUX_INVALID;
            continue;
        }
        if (wire == 2) {
            if (!varint(in, n, &pos, &value)) return NX_MUX_INVALID;
        } else if (wire == 1 || wire == 5) value = wire == 1 ? 8 : 4;
        else return NX_MUX_UNSUPPORTED;
        if (value > n - pos) return NX_MUX_INVALID;
        if (field == 1) match = value == sizeof(flow)-1 && !memcmp(in + pos, flow, sizeof(flow)-1);
        pos += (size_t)value;
    }
    return match ? NX_READY : NX_MUX_UNSUPPORTED;
}

static int read_request(const uint8_t *in, size_t len, uint32_t allowed, nx_mux_request *r, size_t *used) {
    if ((!in && len) || !r || !used) return NX_MUX_INVALID;
    if (!len) return NX_READ;
    if (in[0]) return NX_MUX_UNSUPPORTED;
    if (len < 18) return NX_READ;
    const size_t addon = in[17];
    if (addon && !(allowed & NX_MUX_VISION)) return NX_MUX_UNSUPPORTED;
    if (!addon && (allowed & NX_MUX_VISION) && !(allowed & NX_MUX_ALLOW_PLAIN)) return NX_MUX_UNSUPPORTED;
    size_t pos = 18 + addon;
    if (len <= pos) return NX_READ;
    const uint8_t wire = in[pos++];
    const uint8_t cmd = wire == 3 ? NX_MUX_OPEN : wire;
    if (wire < 1 || wire > 3 || !(allowed & cmd) || (addon && cmd == NX_MUX_UDP)) return NX_MUX_UNSUPPORTED;
    if (addon) {
        int status = check_flow(in + 18, addon);
        if (status != NX_READY) return status;
    }
    nx_mux_request result = {.key = in + 1, .flags = (uint8_t)(cmd | (addon ? NX_MUX_VISION : 0))};
    if (cmd != NX_MUX_OPEN) {
        if (len - pos < 3) return NX_READ;
        result.port = (uint16_t)((in[pos] << 8) | in[pos+1]);
        if (!result.port && cmd == NX_MUX_TCP) return NX_MUX_INVALID;
        const uint8_t kind = in[pos+2];
        pos += 3;
        if (kind == 1 || kind == 3) {
            result.family = kind == 1 ? 4 : 6;
            result.length = kind == 1 ? 4 : 16;
        } else if (kind == 2) {
            if (len == pos) return NX_READ;
            result.length = in[pos++];
        } else return NX_MUX_UNSUPPORTED;
        if (len - pos < result.length) return NX_READ;
        result.address = in + pos;
        if (!valid_address(result.family, result.address, result.length) || !valid_port(&result)) return NX_MUX_INVALID;
        pos += result.length;
    }
    *r = result;
    *used = pos;
    return NX_READY;
}

#ifdef NEXUS_PROTOCOL_MODULES
extern const nx_resource_v1 nx_vless_resource;
#endif
#ifdef NEXUS_BUILTIN_CODECS
const nx_protocol_v3 *nx_builtin_vless(void) {
#else
NX_PROTOCOL_EXPORT const nx_protocol_v3 *nexus_protocol(void) {
#endif
    static const nx_mux_requests_v1 requests = {sizeof(nx_mux_requests_v1), KEY, HEADER, read_request, write_request};
    static const nx_mux_v1 codec = {NX_MUX_ABI, sizeof(nx_mux_v1), "vless", NULL, &requests};
    static const nx_protocol_v3 api = {
#ifdef NEXUS_PROTOCOL_MODULES
        .resource = &nx_vless_resource,
#endif
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3),
        .capabilities = NX_MUX_CODEC | NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS, .mux = &codec
    };
    return &api;
}
