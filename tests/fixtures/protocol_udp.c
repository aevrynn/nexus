/* UDP batch traffic and connected loopback endpoints on one relay worker. No external network. */
#include <nexus/protocol_plugin.h>
#include <stdlib.h>
#include <string.h>

struct state {
    const nx_runtime_v1 *runtime;
    const nx_udp_v1 *udp;
    nx_task_scope *scope;
    uint64_t socket, generation, tx, rx, timeout, stale, shutdown, cancelled, closed;
    uint64_t dial, abandoned, outbound, other, forged, reply, check;
    nx_udp_packet send[5], receive[4], extra, response;
    int connected;
    unsigned sent, received, flags, stopped, drained, gro;
    uint16_t port, client_port;
};

static void done(void *, uint64_t, uint64_t, int, const nx_udp_packet *, size_t);

static uint64_t read_packets(struct state *s, uint32_t ms) {
    return s->udp->receive(s->scope, s->generation, s->socket, s->receive, 4, ms, done, s);
}

static void send_packets(struct state *s) {
    size_t n = 5 - s->sent;
    s->tx = s->udp->send(s->scope, s->generation, s->outbound, s->send + s->sent, n, 3000, done, s);
    if (!s->tx || s->udp->release(s->scope, s->send[s->sent].lease)) abort();
}

static void dialed(void *user, uint64_t id, uint64_t gen, int status, uint64_t socket, uint16_t port) {
    struct state *s = user;
    if (id == s->abandoned && id) {
        if (status != NX_TASK_CANCELLED || socket || port || gen != 1) abort();
        s->flags |= 32;
        return;
    }
    if (!id || id != s->dial || gen != 1 || status != NX_TASK_OK || !socket ||
        socket == s->socket || !port || port == s->port) abort();
    s->outbound = socket;
    s->client_port = port;
    nx_udp_packet invalid[2] = {s->send[0], s->send[1]};
    invalid[1].port = port;
    if (s->udp->send(s->scope, gen, socket, invalid, 2, 3000, done, s)) abort();
    if (!(s->rx = read_packets(s, 3000))) abort();
    send_packets(s);
}

static void check_peer_filter(struct state *s) {
    nx_udp_packet *packet = &s->response;
    s->other = s->udp->open(s->scope, 1, 4, 0, NULL);
    if (!s->other || !s->udp->borrow(s->scope, 16, packet)) abort();
    packet->peer.family = 4;
    packet->peer.bytes[0] = 127;
    packet->peer.bytes[3] = 1;
    packet->port = s->client_port;
    memcpy(nx_buffer_append(&packet->buffer, 2), "no", 2);
    s->check = s->udp->receive(s->scope, 1, s->outbound, s->receive, 1, 3000, done, s);
    s->forged = s->udp->send(s->scope, 1, s->other, packet, 1, 3000, done, s);
    if (!s->check || !s->forged) abort();
}

static void done(void *user, uint64_t id, uint64_t gen, int status, const nx_udp_packet *p, size_t count) {
    struct state *s = user;
    if (s->drained || s->runtime->cancel(s->scope, id)) abort();
    if (id == s->tx) {
        if (status != NX_TASK_OK || !count || !p || gen != 1 || count > 5 - s->sent) abort();
        for (size_t i = 0; i < count; ++i) {
            nx_udp_packet *src = &s->send[s->sent];
            if (p[i].lease != src->lease || p[i].buffer.length > src->buffer.length ||
                p[i].port != s->port || p[i].peer.family != 4 || p[i].peer.bytes[0] != 127) abort();
            if (p[i].buffer.length < src->buffer.length) {
                if (i + 1 != count || !src->segment_size || !p[i].buffer.length || p[i].buffer.length % src->segment_size ||
                    !nx_buffer_consume(&src->buffer, p[i].buffer.length)) abort();
                if (src->buffer.length <= src->segment_size) src->segment_size = 0;
            } else {
                if (!s->udp->release(s->scope, src->lease) || s->udp->release(s->scope, src->lease)) abort();
                ++s->sent;
            }
        }
        if (s->sent < 5) send_packets(s);
        else s->flags |= 1;
    } else if (id == s->rx) {
        if (status != NX_TASK_OK || !count || !p || count > 4 || gen != 1) abort();
        for (size_t i = 0; i < count; ++i) {
            if (p[i].lease != s->receive[i].lease || p[i].port != s->client_port || p[i].peer.family != 4 ||
                p[i].peer.bytes[0] != 127 || p[i].scope_id) abort();
            const nx_buffer *b = &p[i].buffer;
            if (s->received == 0) {
                if (b->length != 0) abort();
            } else if (s->received == 1) {
                if (b->length != 2 || memcmp(nx_buffer_data(b), "ok", 2)) abort();
            } else {
                for (size_t off = 0; off < b->length;) {
                    size_t n = b->length - off;
                    if (p[i].segment_size && n > p[i].segment_size) n = p[i].segment_size;
                    static const char *const expected[] = {"abc", "def", "g", "hi", "jk", "!"};
                    if (s->received > 7 || n != strlen(expected[s->received - 2]) ||
                        memcmp(nx_buffer_data(b) + off, expected[s->received - 2], n)) abort();
                    off += n;
                    if (off < b->length) ++s->received;
                }
                if (!b->length) abort();
            }
            ++s->received;
        }
        if (s->received < 8) {
            if (!(s->rx = read_packets(s, 3000))) abort();
        } else if (s->connected) check_peer_filter(s);
        else if (!(s->timeout = read_packets(s, 20))) abort();
    } else if (id == s->forged || id == s->reply || id == s->check) {
        if (status != NX_TASK_OK || gen != 1 || count != 1 || !p || p->buffer.length != 2) abort();
        if (id == s->forged) {
            if (!s->udp->close(s->scope, s->other)) abort();
            memcpy(nx_buffer_data(&s->response.buffer), "ok", 2);
            s->reply = s->udp->send(s->scope, gen, s->socket, &s->response, 1, 3000, done, s);
            if (!s->reply) abort();
        } else if (id == s->reply) {
            if (!s->udp->release(s->scope, s->response.lease)) abort();
            s->flags |= 16;
        } else {
            if (p->lease != s->receive[0].lease || p->port != s->port ||
                memcmp(nx_buffer_data(&p->buffer), "ok", 2)) abort();
            if (!(s->timeout = read_packets(s, 20))) abort();
        }
    } else {
        if (p || count) abort();
        if (id == s->cancelled && status == NX_TASK_CANCELLED) {
            uint64_t temp = s->udp->open(s->scope, gen, 4, 0, NULL);
            s->closed = s->udp->receive(s->scope, gen, temp, s->receive, 1, 3000, done, s);
            if (!s->closed || !s->udp->close(s->scope, temp) || s->udp->close(s->scope, temp)) abort();
        } else if (id == s->closed && status == NX_TASK_CANCELLED) {
            if (s->connected) {
                nx_socket_address local = {.ip = {.family = 4, .bytes = {127,0,0,1}}};
                nx_socket_address peer = local;
                if (s->udp->dial(s->scope, gen, &peer, NULL, 0, 3000, dialed, s)) abort();
                peer.port = s->port;
                if (s->udp->dial(s->scope, gen+1, &peer, NULL, 0, 3000, dialed, s)) abort();
                s->abandoned = s->udp->dial(s->scope, gen, &peer, NULL, 0, 3000, dialed, s);
                if (!s->abandoned || !s->runtime->cancel(s->scope, s->abandoned)) abort();
                s->dial = s->udp->dial(s->scope, gen, &peer, &local, s->gro, 3000, dialed, s);
                if (!s->dial) abort();
            } else {
                s->outbound = s->socket;
                s->client_port = s->port;
                if (!(s->rx = read_packets(s, 3000))) abort();
                send_packets(s);
            }
        } else if (id == s->timeout && status == NX_TASK_TIMEOUT) {
            if (!(s->stale = read_packets(s, 60000))) abort();
            s->flags |= 2;
        } else if (id == s->stale && gen == 1 && status == NX_TASK_STALE) {
            s->flags |= 4;
        } else if (id == s->shutdown && s->stopped && status == NX_TASK_CANCELLED) {
            s->flags |= 8;
        } else abort();
    }
}

static void start(void *cfg, nx_task_scope *scope, uint64_t gen) {
    struct state *s = cfg;
    const nx_udp_v1 *u = s->udp;
    s->generation = gen;
    s->scope = scope;
    nx_udp_packet probe;
    if (u->borrow(scope, 0, &probe) || u->borrow(scope, 65537, &probe) || !u->borrow(scope, 16, &probe)) abort();
    uint64_t old = probe.lease;
    if (!u->release(scope, old) || !u->borrow(scope, 16, &probe) || u->release(scope, old) ||
        !u->release(scope, probe.lease)) abort();
    if (u->open(scope, gen, 7, 0, NULL) || u->open(scope, gen + 1, 4, 0, NULL)) abort();
    nx_socket_address local = {.ip = {.family = 4, .bytes = {127,0,0,1}}};
    if (!u->listen || u->listen(scope, gen+1, &local, 0, NULL)) abort();
    s->socket = u->listen(scope, gen, &local, s->gro, &s->port);
    if (!s->socket || !s->port) abort();
    for (size_t i = 0; i < 4; ++i)
        if (!u->borrow(scope, 65536, &s->receive[i])) abort();
    for (size_t i = 0; i < 5; ++i) {
        nx_udp_packet *p = &s->send[i];
        if (!u->borrow(scope, 64, p)) abort();
        p->port = s->port;
        p->peer.family = 4;
        p->peer.bytes[0] = 127;
        p->peer.bytes[3] = 1;
        p->buffer.offset = 4;
        if (i == 1) memcpy(nx_buffer_append(&p->buffer, 2), "ok", 2);
        if (i == 2) { memcpy(nx_buffer_append(&p->buffer, 7), "abcdefg", 7); p->segment_size = 3; }
        if (i == 3) { memcpy(nx_buffer_append(&p->buffer, 4), "hijk", 4); p->segment_size = 2; }
        if (i == 4) memcpy(nx_buffer_append(&p->buffer, 1), "!", 1);
        if (s->connected && i % 2 == 0) { p->port = 0; p->peer = (nx_ip_address){0}; }
    }
    nx_udp_packet duplicate[2] = {s->send[0], s->send[0]};
    nx_udp_packet invalid[2] = {s->send[1], s->send[3]};
    invalid[1].segment_size = 4;
    if (u->send(scope, gen, s->socket, duplicate, 2, 100, done, s) ||
        u->send(scope, gen, s->socket, invalid, 2, 100, done, s) ||
        u->send(scope, gen, s->socket, duplicate, NX_UDP_BATCH_MAX + 1, 100, done, s)) abort();
    if (!(s->cancelled = read_packets(s, 3000)) || read_packets(s, 3000) ||
        u->release(scope, s->receive[0].lease) || !s->runtime->cancel(scope, s->cancelled)) abort();
}

static void changed(void *cfg, nx_task_scope *scope, uint64_t gen) {
    struct state *s = cfg;
    if (s->udp->close(scope, s->socket) || s->udp->close(scope, s->outbound) || read_packets(s, 1)) abort();
    s->generation = gen;
    s->socket = s->udp->open(scope, gen, 4, NX_UDP_GRO, NULL);
    if (!s->socket) abort();
    /* Old in-flight leases stay pinned until their completion. */
    if (!s->udp->borrow(scope, 65536, &s->extra)) abort();
    s->shutdown = s->udp->receive(scope, gen, s->socket, &s->extra, 1, 60000, done, s);
    if (!s->shutdown) abort();
}
static void stop(void *cfg, nx_task_scope *scope) {
    struct state *s = cfg;
    if (s->stopped++ || s->udp->open(scope, s->generation, 4, 0, NULL)) abort();
}
static void drained(void *cfg, nx_task_scope *scope) {
    struct state *s = cfg;
    nx_scope_stats_v1 stats;
    if (!s->runtime->snapshot(scope, &stats) || stats.udp_sent != (s->connected ? 18u : 14u) ||
        stats.udp_received != (s->connected ? 16u : 14u) ||
        stats.pending || stats.tcp_handles || stats.udp_handles) abort();
    if (s->flags != (s->connected ? 63u : 15u) || s->drained++ || !s->stopped || !s->udp->release(scope, s->extra.lease)) abort();
    for (size_t i = 0; i < 4; ++i)
        if (!s->udp->release(scope, s->receive[i].lease)) abort();
}
static void *configure(const nx_host_v1 *host, uint32_t role, const char *options, size_t length) {
    if (role != NX_INBOUND || !host->runtime || host->runtime->size < sizeof(nx_runtime_v1)) return NULL;
    const nx_udp_v1 *u = host->runtime->udp;
    if (!u || u->version != NX_UDP_ABI || u->size < sizeof(*u) || !u->dial || u->open(NULL, 1, 4, 0, NULL)) return NULL;
    struct state *s = calloc(1, sizeof(*s));
    if (s) {
        s->runtime = host->runtime;
        s->udp = u;
        if (length >= 4 && !memcmp(options, "dial", 4)) s->connected = 1;
        if (length >= 3 && !memcmp(options + length - 3, "gro", 3)) s->gro = NX_UDP_GRO;
    }
    return s;
}
static void release(void *cfg) {
    struct state *s = cfg;
    if (s->scope && !s->drained) abort();
    free(cfg);
}
static void *open_session(const void *cfg) {
    unsigned *v = malloc(sizeof(*v));
    if (v) *v = ((const struct state *)cfg)->flags;
    return v;
}
static int handshake(void *session, nx_destination *dst, uint8_t *buf, size_t capacity, size_t n, size_t *count) {
    (void)dst; (void)n;
    unsigned *v = session;
    if (!capacity || *v > 255) return -1;
    buf[0] = (uint8_t)*v;
    *v = 256;
    *count = 1;
    return NX_WRITE;
}
NX_PROTOCOL_EXPORT const nx_protocol_v3 *nexus_protocol(void) {
    static const nx_lifecycle_v1 life = {NX_RUNTIME_ABI, sizeof(nx_lifecycle_v1), start, changed, stop, drained};
    static const nx_protocol_v3 api = {
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3), .capabilities = NX_INBOUND,
        .configure = configure, .release = release, .open = open_session, .close = free,
        .handshake = handshake, .handshake_capacity = 1, .lifecycle = &life
    };
    return &api;
}
