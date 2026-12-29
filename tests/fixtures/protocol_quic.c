/* QUIC transport stays in the host. The fixture supplies the UDP path. */
#include <nexus/protocol_plugin.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "QUIC fixture line %d\n", __LINE__); abort(); } } while (0)
struct state {
    const nx_runtime_v1 *rt;
    const nx_quic_v1 *q;
    nx_task_scope *scope;
    uint64_t conn, socket, tx, rx;
    nx_udp_packet in, out;
    uint16_t port;
    unsigned flags, sent;
    uint64_t credit[2], acked[2];
    int echo, changed;
    int64_t bidi, uni;
};
static int event(void *user, uint32_t kind, int64_t id, uint64_t offset,
                 const uint8_t *data, size_t n, uint64_t code) {
    struct state *s = user;
    CHECK(!s->q->close(s->scope, s->conn));
    if (kind == NX_QUIC_READY) {
        CHECK(!s->echo || code);
        s->flags |= 1;
    } else if (kind == NX_QUIC_DATAGRAM && s->echo) {
        CHECK(n == 4 && !memcmp(data, "ping", 4));
        s->flags |= 4;
    } else if (kind == NX_QUIC_ACK && s->echo) {
        CHECK(id == s->bidi || id == s->uni);
        unsigned index = id == s->bidi ? 0u : 1u;
        CHECK(offset == s->acked[index] && offset + code <= 4);
        s->acked[index] += code;
        if (s->acked[0] == 4 && s->acked[1] == 4) s->flags |= 64;
    } else if ((kind & NX_QUIC_DATA) && s->echo) {
        CHECK(id == s->bidi || id == 3);
        s->credit[id == s->bidi ? 0 : 1] += n;
        CHECK(offset + n <= 4 && (!n || !memcmp(data, "ping" + offset, n)));
        if (kind & NX_QUIC_FIN) s->flags |= id == s->bidi ? 8u : 16u;
    }
    return 0;
}
static void done(void *, uint64_t, uint64_t, int, const nx_udp_packet *, size_t);
static void drive(struct state *s, const nx_udp_packet *packet) {
    uint32_t delay;
    const nx_udp_v1 *udp = s->rt->udp;
    if (packet) {
        CHECK(packet->port == s->port);
        nx_quic_op in = {.kind=NX_QUIC_INPUT, .data=nx_buffer_data(&packet->buffer), .length=packet->buffer.length};
        CHECK(s->q->step(s->scope, s->conn, &in, 1, &delay) && in.accepted);
    }
    if (s->flags == 1) {
        nx_quic_op open[] = {{.kind=NX_QUIC_OPEN_BIDI}, {.kind=NX_QUIC_OPEN_UNI}};
        CHECK(s->q->step(s->scope, s->conn, open, 2, &delay));
        CHECK(open[0].accepted && open[0].stream == 0 && open[1].accepted && open[1].stream == 2);
        s->bidi = open[0].stream;
        s->uni = open[1].stream;
        s->flags |= 2;
    }
    for (unsigned i = 0; i < 2; ++i) {
        if (!s->credit[i]) continue;
        nx_quic_op credit = {.kind=NX_QUIC_CONSUME, .stream=i ? 3 : s->bidi, .value=s->credit[i]};
        CHECK(s->q->step(s->scope, s->conn, &credit, 1, &delay) && credit.accepted);
        s->credit[i] = 0;
    }
    if (s->tx || s->flags == (s->echo ? 95u : 3u)) return;
    nx_quic_op op = {.kind=NX_QUIC_FLUSH, .packet=s->out.buffer.base, .capacity=s->out.buffer.capacity};
    if ((s->flags & 2) && s->sent < 3) {
        op.kind = s->sent == 2 ? NX_QUIC_SEND_DATAGRAM : NX_QUIC_SEND_FIN;
        op.stream = s->sent ? s->uni : s->bidi;
        op.data = (const uint8_t*)"ping";
        op.length = 4;
    }
    CHECK(s->q->step(s->scope, s->conn, &op, 1, &delay));
    if (op.length && op.accepted) { CHECK(op.consumed == 4); ++s->sent; }
    if (op.produced) {
        s->out.buffer.length = op.produced;
        s->tx = udp->send(s->scope, 1, s->socket, &s->out, 1, 3000, done, s);
        CHECK(s->tx);
    } else if (!s->rx) {
        s->rx = udp->receive(s->scope, 1, s->socket, &s->in, 1, delay < 3000 ? delay + 1 : 3000, done, s);
        CHECK(s->rx);
    }
}
static void done(void *user, uint64_t task, uint64_t gen, int status, const nx_udp_packet *p, size_t count) {
    struct state *s = user;
    CHECK(gen == 1);
    if (status == NX_TASK_STALE) return;
    if (task == s->tx) {
        CHECK(!status && count == 1);
        s->tx = 0;
        drive(s, NULL);
    } else {
        CHECK(task == s->rx && ((!status && count == 1) || (status == NX_TASK_TIMEOUT && !count)));
        s->rx = 0;
        drive(s, count ? p : NULL);
    }
}
static void start(void *cfg, nx_task_scope *scope, uint64_t gen) {
    struct state *s = cfg;
    s->scope = scope;
    nx_socket_address local = {.ip={.family=4,.bytes={127,0,0,1}}}, peer = local;
    peer.port = s->port;
    const nx_udp_v1 *udp = s->rt->udp;
    s->socket = udp->listen(scope, gen, &local, 0, &local.port);
    CHECK(s->socket && udp->borrow(scope, 2048, &s->in) && udp->borrow(scope, 2048, &s->out));
    s->out.port = peer.port;
    s->out.peer = peer.ip;
    CHECK(!s->q->create(scope, gen+1, &local, &peer, 3000, event, s));
    s->conn = s->q->create(scope, gen, &local, &peer, 3000, event, s);
    CHECK(s->conn);
    drive(s, NULL);
}
static void changed(void *cfg, nx_task_scope *scope, uint64_t gen) {
    struct state *s = cfg;
    uint32_t delay;
    CHECK(gen == 2 && !s->q->step(scope, s->conn, NULL, 0, &delay) && !s->q->close(scope, s->conn));
    s->changed = 1;
    s->flags |= 32;
}
static void stop(void *cfg, nx_task_scope *scope) { (void)cfg; (void)scope; }
static void drained(void *cfg, nx_task_scope *scope) {
    struct state *s = cfg;
    CHECK(s->changed && s->rt->udp->release(scope, s->in.lease) && s->rt->udp->release(scope, s->out.lease));
}
static void *configure(const nx_host_v1 *host, uint32_t role, const char *options, size_t length) {
    const nx_runtime_v1 *rt = host->runtime;
    if (role != NX_INBOUND || !rt || rt->size < sizeof(*rt) || !rt->quic || !length ||
        rt->quic->version != NX_QUIC_ABI || rt->quic->size < sizeof(nx_quic_v1)) return NULL;
    struct state *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->rt = rt;
    s->q = rt->quic;
    s->echo = options[0] == '+';
    for (size_t i = s->echo; i < length; ++i) s->port = (uint16_t)(s->port*10 + options[i]-'0');
    return s;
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
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3), .capabilities = NX_INBOUND | NX_HOST_QUIC,
        .configure = configure, .release = free, .open = open_session, .close = free,
        .handshake = handshake, .handshake_capacity = 1, .lifecycle = &life
    };
    return &api;
}
