/* Loopback-only test codec. The seven-byte handshake authenticates nothing. */
#include <nexus/protocol_plugin.h>
#include <stdlib.h>
#include <string.h>

struct connection {
    uint32_t role;
    unsigned step;
};

static void *configure(const nx_host_v1 *host, uint32_t role, const char *options, size_t length) {
    if (!host || host->version != NX_HOST_ABI || host->size < sizeof(nx_host_v1) ||
        !host->monotonic_ms || !host->secure_random) return NULL;
    uint64_t start = host->monotonic_ms();
    uint8_t sample[16];
    if (host->secure_random(sample, sizeof(sample)) || host->secure_random(NULL, 0) ||
        host->secure_random(NULL, 1) >= 0 || host->monotonic_ms() < start) return NULL;
    const char *expected = role == NX_INBOUND ? "server" : role == NX_ENDPOINT ? "mesh" : "client";
    if (length != strlen(expected) || memcmp(options, expected, length)) return NULL;
    uint32_t *config = malloc(sizeof(*config));
    if (config) *config = role;
    return config;
}

static void *open_session(const void *config) {
    struct connection *s = calloc(1, sizeof(*s));
    if (s) s->role = *(const uint32_t *)config;
    return s;
}

static int handshake(void *opaque, nx_destination *d, uint8_t *buf,
                     size_t capacity, size_t received, size_t *count) {
    struct connection *s = opaque;
    if (capacity < 7) return -1;
    if (s->role == NX_OUTBOUND) {
        switch (s->step++) {
        case 0:
            if (d->network == NX_TCP && (d->family != 4 || d->length != 4)) return -1;
            buf[0] = d->network;
            memcpy(buf + 1, d->host, 4);
            buf[5] = (uint8_t)(d->port >> 8);
            buf[6] = (uint8_t)d->port;
            *count = 7;
            return NX_WRITE;
        case 1:
            *count = 1;
            return NX_READ;
        default:
            return received == 1 && buf[0] == 0x7e ? NX_READY : -1;
        }
    }
    switch (s->step++) {
    case 0:
        *count = 7;
        return NX_READ;
    case 1:
        if (received != 7 || (buf[0] != NX_TCP && buf[0] != NX_UDP)) return -1;
        d->network = buf[0];
        d->family = d->length = 4;
        memcpy(d->host, buf + 1, 4);
        d->port = (uint16_t)((buf[5] << 8) | buf[6]);
        if (d->network == NX_TCP && d->host[0] != 127) return -1;
        buf[0] = 0x7e;
        *count = 1;
        return NX_WRITE;
    default:
        return NX_READY;
    }
}

/* Force the NX_MORE drain path even on short application writes. */
static int transform(void *opaque, nx_io *io, int final) {
    (void)opaque;
    (void)final;
    size_t n = io->available < io->capacity ? io->available : io->capacity;
    if (n > 251) n = 251;
    for (size_t i = 0; i < n; ++i) io->output[i] = io->input[i] ^ 0xa5;
    io->consumed = io->produced = n;
    return n == io->available ? NX_READY : NX_MORE;
}

static const char *principal(void *s, size_t *length) {
    (void)s;
    *length = 6;
    return "tester";
}

static int result(void *s, int connected, uint8_t *out, size_t capacity, size_t *written) {
    (void)s;
    (void)out;
    (void)capacity;
    *written = 0;
    return connected ? NX_READY : -1;
}

static int network(void *cfg, nx_endpoint_network *out) {
    if (*(uint32_t *)cfg != NX_ENDPOINT) return -1;
    *out = (nx_endpoint_network){.revision = 1, .has_ipv4 = 1, .ipv4 = {10, 99, 2, 1}};
    return 1;
}
static int failed(void *cfg) { return cfg == NULL; }
static int bind_worker(void *cfg, uint32_t worker, uint16_t mtu, nx_endpoint_wake wake, void *ctx) {
    (void)worker;
    return cfg && mtu == 1420 && wake && ctx ? 0 : -1;
}
static void unbind_worker(void *cfg, uint32_t worker) { (void)cfg; (void)worker; }
static int send_ip(void *cfg, uint32_t worker, uint64_t revision, const uint8_t *packet, size_t length) {
    (void)worker;
    return cfg && revision == 1 && packet && length ? 1 : -1;
}
static int receive_ip(void *cfg, uint32_t worker, uint64_t revision, uint8_t *packet, size_t cap, size_t *written) {
    (void)worker;
    *written = 0;
    return cfg && revision == 1 && packet && cap ? 0 : -1;
}
static const nx_endpoint_v1 endpoint = {
    sizeof(nx_endpoint_v1), network, failed, bind_worker, unbind_worker, send_ip, receive_ip
};

NX_PROTOCOL_EXPORT const nx_protocol_v2 *nexus_protocol(void) {
    static const nx_protocol_v2 api = {
#ifdef BAD_ABI
        NX_PROTOCOL_ABI - 1,
#else
        NX_PROTOCOL_ABI,
#endif
        sizeof(nx_protocol_v2), NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS | NX_ENDPOINT,
        configure, free, open_session, free, handshake, transform, transform, principal, result, &endpoint
    };
    return &api;
}
