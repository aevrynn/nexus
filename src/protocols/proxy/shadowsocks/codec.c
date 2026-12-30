#if __has_include(<nexus/protocol_plugin.h>)
#include <nexus/protocol_plugin.h>
#else
#include "../../../../include/nexus/protocol_plugin.h"
#endif
#include <string.h>

static void put64(uint8_t *out, uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) out[i] = (uint8_t)(value >> (56 - 8*i));
}
static uint64_t get64(const uint8_t *in) {
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) value = (value << 8) | in[i];
    return value;
}
static size_t address_length(const uint8_t *in, size_t n) {
    if (!in || !n) return 0;
    size_t length;
    switch (in[0]) {
    case 1: length = 7; break;
    case 4: length = 19; break;
    case 3:
        if (n < 2 || !in[1]) return 0;
        length = in[1] + 4u;
        break;
    default: return 0;
    }
    return length <= n ? length : 0;
}
static int write_prefix(uint8_t *out, size_t size, int response, uint64_t time,
                        uint16_t length, const uint8_t *binding, size_t n) {
    if (!out || size < 11+n || (n && !binding)) return NX_SESSION_LENGTH;
    out[0] = (uint8_t)response;
    put64(out+1, time);
    if (n) memcpy(out+9, binding, n);
    out[9+n] = (uint8_t)(length >> 8);
    out[10+n] = (uint8_t)length;
    return NX_READY;
}
static int read_prefix(const uint8_t *in, size_t size, int response, uint64_t now,
                       size_t n, uint64_t *time, uint16_t *length) {
    if (!in || size < 11+n || !time || !length) return NX_SESSION_LENGTH;
    if (in[0] != response) return NX_SESSION_TYPE;
    uint64_t t = get64(in+1);
    if ((t > now ? t-now : now-t) > 30) return NX_SESSION_TIME;
    *time = t;
    *length = (uint16_t)((in[9+n] << 8) | in[10+n]);
    return NX_READY;
}
static int write_fixed(uint8_t *out, size_t size, int response, uint64_t time,
                       uint16_t length, const uint8_t *binding, size_t n) {
    if (response ? (n != 16 && n != 32) : n != 0) return NX_SESSION_BINDING;
    return write_prefix(out, size, response, time, length, binding, n);
}
static int read_fixed(const uint8_t *in, size_t size, int response, uint64_t now,
                      size_t n, uint64_t *time, uint16_t *length, size_t *offset) {
    if (response ? (n != 16 && n != 32) : n != 0) return NX_SESSION_BINDING;
    if (!offset || size != 11+n) return NX_SESSION_LENGTH;
    *offset = 9;
    return read_prefix(in, size, response, now, n, time, length);
}
static int write_request(uint8_t *out, size_t size, const uint8_t *addr, size_t a,
                         const uint8_t *pad, size_t p, const uint8_t *data, size_t d) {
    if (!a || address_length(addr,a) != a) return NX_SESSION_ADDRESS;
    if (p > 900 || (!p && !d)) return NX_SESSION_PADDING;
    if (!out || size > 65535 || size < a+2+p || d != size-a-2-p ||
        (p && !pad) || (d && !data)) return NX_SESSION_LENGTH;
    memcpy(out,addr,a);
    out[a] = (uint8_t)(p >> 8);
    out[a+1] = (uint8_t)p;
    if (p) memcpy(out+a+2,pad,p);
    if (d) memcpy(out+a+2+p,data,d);
    return NX_READY;
}
static int read_request(const uint8_t *in, size_t n, nx_session_fields *f) {
    if (!f || n > 65535) return NX_SESSION_LENGTH;
    size_t a = address_length(in,n);
    if (!a) return NX_SESSION_ADDRESS;
    if (n-a < 2) return NX_SESSION_LENGTH;
    size_t p = (in[a] << 8) | in[a+1];
    if (p > 900 || p > n-a-2 || (!p && n == a+2)) return NX_SESSION_PADDING;
    f->address_offset = 0;
    f->address_size = a;
    f->payload_offset = a+2+p;
    return NX_READY;
}
static int write_packet(uint8_t *header, uint8_t *out, size_t size,
                        const uint8_t *session, uint64_t id, uint64_t time, const uint8_t *client,
                        const uint8_t *addr, size_t a, const uint8_t *pad, size_t p) {
    if (!a || address_length(addr,a) != a) return NX_SESSION_ADDRESS;
    size_t fixed = client ? 19 : 11;
    if (!header || !session || p > 65535 || size != fixed+p+a || size > 65535 || (p && !pad))
        return NX_SESSION_LENGTH;
    if (client && !memcmp(client,session,8)) return NX_SESSION_COLLISION;
    int rc = write_prefix(out,size,client != NULL,time,(uint16_t)p,client,fixed-11);
    if (rc) return rc;
    memcpy(header,session,8);
    put64(header+8,id);
    if (p) memcpy(out+fixed,pad,p);
    memcpy(out+fixed+p,addr,a);
    return NX_READY;
}
static int read_packet(const uint8_t *header, const uint8_t *body, size_t size, uint64_t now,
                       const uint8_t *client, nx_session_fields *f) {
    if (!header || !f || size > 65535) return NX_SESSION_LENGTH;
    size_t fixed = client ? 19 : 11;
    uint16_t p;
    int rc = read_prefix(body,size,client != NULL,now,fixed-11,&f->timestamp,&p);
    if (rc) return rc;
    if (client && memcmp(client,body+9,8)) return NX_SESSION_BINDING;
    if (client && !memcmp(client,header,8)) return NX_SESSION_COLLISION;
    if (p > size-fixed) return NX_SESSION_LENGTH;
    f->packet_id = get64(header+8);
    f->address_offset = fixed+p;
    f->address_size = address_length(body+fixed+p,size-fixed-p);
    if (!f->address_size) return NX_SESSION_ADDRESS;
    f->payload_offset = f->address_offset + f->address_size;
    return NX_READY;
}

static int start_channel(nx_channel_state *s, void *key, nx_channel_apply apply, int sealing) {
    if (!s || s->version != NX_CHANNEL_ABI || s->size < sizeof(*s) || !key || !apply ||
        s->active || s->key || (sealing != 0 && sealing != 1)) return NX_SESSION_BINDING;
    s->key = key;
    s->apply = apply;
    memset(s->nonce,0,sizeof(s->nonce));
    s->sealing = (uint8_t)sealing;
    s->active = 1;
    return NX_READY;
}

static int fail_channel(nx_channel_state *s, int error) {
    if (s) s->active = 0;
    return error;
}

static int process_chunk(nx_channel_state *s, const uint8_t *in, size_t n, uint8_t *out, size_t capacity) {
    if (!s || !s->active) return NX_SESSION_CLOSED;
    s->active = 0;
    if ((!in && n) || (s->sealing ? n > 65535 : (n < 16 || n > 65551))) return NX_SESSION_LENGTH;
    size_t need = s->sealing ? n+16 : n-16;
    if (capacity < need || (!out && need)) return NX_SESSION_LENGTH;
    int rc = s->apply(s->key,s->nonce,in,n,out,need);
    if (rc) return rc;
    for (size_t i=0; i<sizeof(s->nonce); ++i) {
        if (++s->nonce[i]) { s->active = 1; break; }
    }
    return NX_READY;
}

static int encode_frame(nx_channel_state *s, const uint8_t *in, size_t n, uint8_t *out, size_t capacity) {
    if (!s || !s->active) return NX_SESSION_CLOSED;
    if (!s->sealing || !out || n > 65535 || capacity < n+34) return fail_channel(s,NX_SESSION_LENGTH);
    const uint8_t length[2] = {(uint8_t)(n>>8),(uint8_t)n};
    int rc = process_chunk(s,length,2,out,18);
    return rc ? rc : process_chunk(s,in,n,out+18,n+16);
}

static int decode_length(void *state, const uint8_t *header, size_t *body, size_t *plain) {
    nx_channel_state *s = state;
    if (!s || s->sealing || !body || !plain) return fail_channel(s,NX_SESSION_BINDING);
    uint8_t bytes[2];
    int rc = process_chunk(s,header,18,bytes,2);
    if (rc) return rc;
    *plain = (bytes[0]<<8) | bytes[1];
    *body = *plain + 16;
    return NX_READY;
}

static int decode_body(void *state, const uint8_t *body, size_t n, uint8_t *plain, size_t size) {
    nx_channel_state *s = state;
    if (!s || s->sealing || size > 65535 || n != size+16) return fail_channel(s,NX_SESSION_LENGTH);
    return process_chunk(s,body,n,plain,size);
}

static int begin_channel(nx_channel_state *s, uint8_t *out, size_t size, uint64_t time,
                         const uint8_t *binding, size_t n, const uint8_t *addr, size_t a,
                         const uint8_t *pad, size_t p, const uint8_t *payload, size_t d) {
    if (!s || !s->active) return NX_SESSION_CLOSED;
    if (!s->sealing || !out || (n && n!=16 && n!=32) || size<43+n || size-43-n>65535)
        return fail_channel(s,NX_SESSION_LENGTH);
    size_t length=size-43-n;
    if (n && (a || p || !d || d!=length || !payload)) return fail_channel(s,NX_SESSION_LENGTH);
    int rc=write_fixed(out,11+n,n!=0,time,(uint16_t)length,binding,n);
    if (rc) return fail_channel(s,rc);
    rc=process_chunk(s,out,11+n,out,27+n);
    if (rc) return rc;
    uint8_t *second=out+27+n;
    if (!n) {
        rc=write_request(second,length,addr,a,pad,p,payload,d);
        if (rc) {
            memset(second,0,length);
            return fail_channel(s,rc);
        }
        payload=second;
    }
    rc=process_chunk(s,payload,length,second,length+16);
    if (rc) memset(second,0,length);
    return rc;
}

static int accept_prefix(nx_channel_state *s, const uint8_t *input, size_t length,
                         int response, uint64_t now, size_t n, uint8_t *binding,
                         uint16_t *next_length, nx_replay_admit admit, void *context) {
    if (!s || s->sealing || !next_length || (response ? (!binding || (n!=16 && n!=32)) : (n || !admit)))
        return fail_channel(s,NX_SESSION_BINDING);
    if (length != 27+n) return fail_channel(s,NX_SESSION_LENGTH);
    uint8_t header[43];
    int rc = process_chunk(s,input,length,header,sizeof(header));
    if (rc) return rc;
    uint64_t time;
    rc = read_prefix(header,11+n,response,now,n,&time,next_length);
    if (rc) return fail_channel(s,rc);
    if (response) memcpy(binding,header+9,n);
    else if (admit(context,time)) return fail_channel(s,NX_SESSION_REPLAY);
    return NX_READY;
}

static int identities(size_t count, const uint8_t *mask, uint8_t *output, size_t capacity,
                      nx_identity_transform transform, void *context) {
    if (count>8 || count>capacity/16 || (count && (!transform || !output))) return NX_SESSION_LENGTH;
    for (size_t i=0; i<count; ++i)
        if (transform(context,i,mask,output+16*i)) return NX_SESSION_BACKEND;
    return NX_READY;
}

#ifdef NEXUS_BUILTIN_CODECS
const nx_protocol_v3 *nx_builtin_shadowsocks(void) {
#else
NX_PROTOCOL_EXPORT const nx_protocol_v3 *nexus_protocol(void) {
#endif
    static const nx_record_v1 records = {
        NX_RECORD_ABI, sizeof(nx_record_v1), 18, 65551, 65535, decode_length, decode_body
    };
    static const nx_channel_v1 channel = {
        NX_CHANNEL_ABI, sizeof(nx_channel_v1), start_channel, process_chunk, encode_frame,
        accept_prefix, identities, &records, begin_channel
    };
    static const nx_session_v1 codec = {
        NX_SESSION_ABI, sizeof(nx_session_v1), "shadowsocks-2022",
        write_fixed, read_fixed, write_request, read_request, write_packet, read_packet, &channel
    };
    static const nx_protocol_v3 api = {
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3),
        .capabilities = NX_SESSION_CODEC | NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS | NX_SOCKS_ADDRESS,
        .session_codec = &codec
    };
    return &api;
}
