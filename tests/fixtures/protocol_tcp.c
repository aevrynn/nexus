/* In-process host stream and pool checks. All traffic stays on loopback. */
#include <nexus/protocol_plugin.h>
#include <stdlib.h>
#include <string.h>

struct state {
    const nx_runtime_v1 *rt;
    const nx_tcp_v1 *tcp;
    nx_task_scope *scope;
    nx_block_lease views[4];
    uint64_t ids[4], listener, accept, dial, client, server, read, write, eof, pending;
    size_t sent, received;
    unsigned flags;
    uint16_t tls_port;
    int carrier, route, reject, protect, timeout, reset, exact, short_read;
    uint64_t finish, opening, cancelled;
    int cancellation_seen;
};

static void complete(void *, uint64_t, uint64_t, int, uint64_t, size_t);

static uint64_t transfer(struct state *s, int write) {
    size_t offset = write ? s->sent : s->received;
    nx_block_lease *base = s->views + (write ? 0 : 2);
    size_t i = offset >= 3;
    if (s->exact) {
        if (offset) abort();
        if (write) return s->tcp->write_all(s->scope, 1, s->client, base, 2, 3000, complete, s);
        return s->tcp->read_exact(s->scope, 1, s->server, base, 2, 3000, complete, s);
    }
    if (write)
        return s->tcp->write(s->scope, 1, s->client, base+i, 2-i, 3000, complete, s);
    return s->tcp->read(s->scope, 1, s->server, base+i, 2-i, 3000, complete, s);
}

static void complete(void *user, uint64_t task, uint64_t gen, int status, uint64_t stream, size_t n) {
    struct state *s = user;
    const nx_tcp_v1 *tcp = s->tcp;
    if (s->rt->cancel(s->scope, task) || gen != 1) abort();
    if (task == s->cancelled) {
        if (s->cancellation_seen || status != NX_TASK_CANCELLED || stream || n) abort();
        s->cancellation_seen = 1;
        return;
    }
    if (task == s->dial && s->reject) {
        int expected = s->reset ? NX_TASK_STALE : (s->timeout ? NX_TASK_TIMEOUT : NX_TASK_FAILED);
        if (status != expected || stream || n) abort();
        s->flags |= 3;
        return;
    }
    if (task == s->finish) {
        if (status != NX_TASK_OK || stream != s->client || n || tcp->shutdown_write(s->scope, stream)) abort();
        s->flags |= 1;
        return;
    }
    if (task == s->pending) {
        if (status != NX_TASK_STALE || stream || n) abort();
        s->flags |= 4;
        return;
    }
    if (task == s->eof) {
        if (status != NX_TASK_EOF || n || stream != s->server || tcp->park(s->scope, gen, stream, 5000, NULL, NULL)) abort();
        s->flags |= 2;
        return;
    }
    int partial_eof = s->short_read && task == s->read;
    if (status != (partial_eof ? NX_TASK_EOF : NX_TASK_OK) || !stream) abort();
    if (task == s->accept || task == s->dial) {
        if (n) abort();
        if (tcp->park(s->scope, gen, stream, 0, NULL, NULL) || tcp->park(s->scope, gen+1, stream, 5000, NULL, NULL) ||
            tcp->park(s->scope, gen, s->listener, 5000, NULL, NULL)) abort();
        uint64_t ticket = tcp->park(s->scope, gen, stream, 5000, NULL, NULL);
        if (!ticket || tcp->close(s->scope, stream) || tcp->resume(s->scope, gen+1, ticket) ||
            tcp->discard(s->scope, gen+1, ticket)) abort();
        uint64_t fresh = tcp->resume(s->scope, gen, ticket);
        if (!fresh || fresh == stream || tcp->resume(s->scope, gen, ticket) ||
            tcp->discard(s->scope, gen, ticket) || tcp->close(s->scope, stream)) abort();
        stream = fresh;
        if (task == s->accept) s->server = stream;
        else s->client = stream;
        const uint8_t *alpn = NULL;
        size_t length = 0;
        if (s->tls_port) {
            if (!tcp->alpn(s->scope, stream, &alpn, &length) || length != 10 ||
                memcmp(alpn, "nx-fixture", length) || tcp->shutdown_write(s->scope, stream)) abort();
            s->server = stream;
        } else if (tcp->alpn(s->scope, stream, &alpn, &length)) abort();
        if (!s->client || !s->server) return;
        s->read = transfer(s, 0);
        s->write = transfer(s, 1);
        if (tcp->park(s->scope, gen, s->server, 5000, NULL, NULL) || tcp->park(s->scope, gen, s->client, 5000, NULL, NULL) ||
            !s->read || !s->write || transfer(s, 0) || transfer(s, 1) ||
            tcp->shutdown_write(s->scope, s->client) || s->rt->pool->release(s->scope, s->ids, 4)) abort();
        return;
    }
    int writing = task == s->write;
    if ((!writing && task != s->read) || !n || stream != (writing ? s->client : s->server)) abort();
    size_t *progress = writing ? &s->sent : &s->received;
    if (n > 6 - *progress || (s->exact && n != 6)) abort();
    while (n) {
        nx_buffer *b = &s->views[(writing ? 0 : 2) + (*progress >= 3)].buffer;
        size_t take = 3 - *progress % 3;
        if (take > n) take = n;
        if (writing) {
            if (!nx_buffer_consume(b, take)) abort();
        } else {
            if (memcmp(b->base + b->offset + b->length, "abcdef" + *progress, take)) abort();
            b->length += take;
        }
        *progress += take;
        n -= take;
    }
    nx_scope_stats_v1 stats;
    if (!s->rt->snapshot(s->scope, &stats) || stats.tcp_read != s->received ||
        stats.tcp_written != s->sent || stats.tcp_handles != (s->tls_port ? 2u : 3u) || stats.udp_handles) abort();
    if (*progress < 6) {
        uint64_t id = transfer(s, writing);
        if (!id) abort();
        if (writing) s->write = id;
        else s->read = id;
    } else if (s->tls_port && (s->received != 6 || s->sent != 6)) {
        // asyncio's TLS server answers close_notify before the application
        // can echo pending bytes. Finish only after the full response.
        return;
    } else {
        if (s->route && (writing || s->tls_port)) {
            s->finish = tcp->finish_write(s->scope, gen, stream, 3000, complete, s);
            if (!s->finish || tcp->finish_write(s->scope, gen, stream, 3000, complete, s)) abort();
            if (!s->tls_port) return;
        } else if (writing) {
            if (!tcp->shutdown_write(s->scope, stream) || tcp->shutdown_write(s->scope, stream)) abort();
            s->flags |= 1;
            return;
        }
        s->views[2].buffer.length = 0;
        s->eof = tcp->read(s->scope, 1, stream, s->views+2, 1, 3000, complete, s);
        if (!s->eof) abort();
        s->pending = tcp->accept(s->scope, 1, s->listener, 60000, complete, s);
        if (!s->pending) abort();
    }
}

static void opened(void *user, uint64_t task, uint64_t gen, int status, uint64_t socket, uint16_t port) {
    struct state *s = user;
    if (task != s->opening || gen != 1) abort();
    if (s->reject) {
        if (socket || port || status != (s->timeout ? NX_TASK_TIMEOUT : NX_TASK_FAILED)) abort();
    } else if (status || !port || !socket || !s->rt->udp->close(s->scope, socket)) abort();
    s->flags |= 8;
}

static void start(void *cfg, nx_task_scope *scope, uint64_t gen) {
    struct state *s = cfg;
    s->scope = scope;
    const nx_pool_v1 *pool = s->rt->pool;
    const nx_tcp_v1 *tcp = s->tcp;
    size_t sizes[] = {3,3,3,0};
    if (pool->borrow(scope, sizes, s->views, 4) || pool->borrow(scope, sizes, s->views, 0) ||
        pool->borrow(scope, sizes, s->views, NX_POOL_BATCH_MAX+1)) abort();
    sizes[3] = s->short_read ? 4 : 3;
    if (!pool->borrow(scope, sizes, s->views, 4)) abort();
    for (size_t i=0; i<4; ++i) {
        s->ids[i] = s->views[i].lease;
        nx_buffer *b = &s->views[i].buffer;
        b->offset = b->capacity - 3 - (s->short_read && i == 3);
        if (i < 2) memcpy(nx_buffer_append(b, 3), "abcdef" + 3*i, 3);
    }
    uint64_t dup[] = {s->ids[0], s->ids[0]};
    if (pool->release(scope, dup, 2)) abort();
    nx_socket_address local = {.ip = {.family = 4, .bytes = {127,0,0,1}}};
    if (tcp->listen(scope, gen+1, &local, NULL) || tcp->dial(scope, gen, &local, 3000, complete, s)) abort();
    s->listener = tcp->listen(scope, gen, &local, &local.port);
    if (!s->listener || !local.port) abort();
    nx_socket_address invalid = {.ip = {.family = 4}, .port = local.port};
    if (tcp->dial(scope, gen, &invalid, 3000, complete, s)) abort();
    invalid.ip.family = 6;
    invalid.ip.bytes[10] = invalid.ip.bytes[11] = 255;
    if (tcp->dial(scope, gen, &invalid, 3000, complete, s)) abort();
    s->cancelled = tcp->dial(scope, gen, &local, 3000, complete, s);
    if (!s->cancelled || !s->rt->cancel(scope, s->cancelled) ||
        s->rt->cancel(scope, s->cancelled) || s->cancellation_seen) abort();
    if (s->protect) {
        if (s->rt->udp->open(scope, gen, 4, 0, NULL)) abort();
        s->opening = s->rt->udp->open_async(scope, gen, 4, NULL, 0, 3000, opened, s);
        if (!s->opening) abort();
    }
    if (s->tls_port) {
        nx_destination dst = {.network=NX_TCP, .family=4, .length=4, .host={127,0,0,1}, .port=s->tls_port};
        if (tcp->connect(scope, gen, &dst, 3000, complete, s)) abort();
        if (s->reject && !(s->pending = tcp->accept(scope, gen, s->listener, 60000, complete, s))) abort();
        s->dial = tcp->connect_tls(scope, gen, &dst, s->timeout ? 200 : 3000, complete, s);
        if (!s->dial) abort();
        return;
    }
    if (s->reject) s->pending = tcp->accept(scope, gen, s->listener, 60000, complete, s);
    else s->accept = tcp->accept(scope, gen, s->listener, 3000, complete, s);
    if (s->route) {
        nx_destination dst = {.network=NX_TCP, .family=4, .length=4, .host={127,0,0,1}, .port=local.port};
        if (tcp->connect_tls(scope, gen, &dst, 3000, complete, s)) abort();
        if (!s->carrier && tcp->connect(scope, gen, &dst, 3000, complete, s)) abort();
        s->dial = (s->carrier ? tcp->connect : tcp->route)(scope, gen, &dst, 3000, complete, s);
        dst.length = 1;
        if (tcp->route(scope, gen, &dst, 3000, complete, s)) abort();
    } else s->dial = tcp->dial(scope, gen, &local, 3000, complete, s);
    if (!(s->accept || s->pending) || !s->dial || tcp->accept(scope, gen, s->listener, 3000, complete, s)) abort();
}
static void changed(void *cfg, nx_task_scope *scope, uint64_t gen) {
    struct state *s = cfg;
    if (gen != 2 || s->tcp->close(scope, s->listener) || s->tcp->close(scope, s->server) ||
        s->tcp->close(scope, s->client)) abort();
}
static void stop(void *cfg, nx_task_scope *scope) {
    struct state *s = cfg;
    if (!s->rt->pool->release(scope, s->ids, 4) || s->rt->pool->release(scope, s->ids, 4)) abort();
}
static void drained(void *cfg, nx_task_scope *scope) {
    struct state *s = cfg;
    if (!s->cancellation_seen || s->flags != (s->protect ? 15u : 7u) || s->scope != scope) abort();
}
static void *configure(const nx_host_v1 *host, uint32_t role, const char *options, size_t length) {
    (void)options; (void)length;
    const nx_runtime_v1 *r = host->runtime;
    if (role != NX_INBOUND || !r || r->size < sizeof(*r) || !r->tcp || !r->pool ||
        r->tcp->version != NX_TCP_ABI || r->pool->version != NX_POOL_ABI) return NULL;
    if (host->size < sizeof(*host) || !nx_tcp_has_reuse(r->tcp) || !r->snapshot) return NULL;
    if (!nx_tcp_has_exact_io(r->tcp)) return NULL;
    nx_tcp_v1 short_api = *r->tcp;
    short_api.size = offsetof(nx_tcp_v1, write_all);
    if (nx_tcp_has_exact_io(&short_api) || !nx_tcp_has_reuse(&short_api)) abort();
    short_api.size = offsetof(nx_tcp_v1, discard);
    if (nx_tcp_has_reuse(&short_api)) abort();
    int carrier = length == 7 && !memcmp(options, "carrier", 7);
    const nx_auth_v1 *auth = host->auth;
    if (carrier && (!auth || auth->version != NX_AUTH_ABI || auth->size < sizeof(*auth) ||
        !auth->verify(auth->context, (const uint8_t*)"fixture", 7) ||
        auth->verify(auth->context, (const uint8_t*)"fixtura", 7) ||
        auth->verify(auth->context, NULL, 7))) return NULL;
    struct state *s = calloc(1, sizeof(*s));
    if (s) {
        s->tcp = r->tcp; s->rt = r;
        s->timeout = length == 7 && !memcmp(options, "timeout", 7);
        s->protect = s->timeout || (int)(length == 7 && !memcmp(options, "protect", 7)) ||
                     (int)(length == 4 && !memcmp(options, "deny", 4));
        s->reject = s->timeout || (length == 5 && !memcmp(options, "block", 5)) ||
                    (length == 4 && !memcmp(options, "deny", 4));
        if (length > 5 && !memcmp(options, "tls:", 4)) {
            unsigned port = 0;
            for (size_t i = 5; i < length; ++i) {
                if (options[i] < '0' || options[i] > '9') abort();
                port = port * 10 + (unsigned)(options[i] - '0');
                if (port > 65535) abort();
            }
            if (!port) abort();
            s->tls_port = (uint16_t)port;
            s->reject = options[4] != '+';
            s->timeout = options[4] == '!';
            s->reset = options[4] == '~';
        }
        s->carrier = carrier;
        s->short_read = length == 5 && !memcmp(options, "short", 5);
        s->exact = s->short_read || carrier || s->tls_port || (length == 5 && !memcmp(options, "exact", 5));
        s->route = s->tls_port || carrier || (length == 5 && !memcmp(options, "route", 5)) || (s->reject && !s->protect);
    }
    return s;
}
static void *open_session(const void *cfg) {
    unsigned *v = malloc(sizeof(*v));
    if (v) *v = ((const struct state *)cfg)->flags;
    return v;
}
static int handshake(void *session, nx_destination *dst, uint8_t *buf, size_t cap, size_t n, size_t *count) {
    (void)dst; (void)cap; (void)n;
    unsigned *v = session;
    if (*v > 255) return -1;
    *buf = (uint8_t)*v;
    *v = 256;
    *count = 1;
    return NX_WRITE;
}
NX_PROTOCOL_EXPORT const nx_protocol_v3 *nexus_protocol(void) {
    static const nx_lifecycle_v1 life = {NX_RUNTIME_ABI, sizeof(nx_lifecycle_v1), start, changed, stop, drained};
    static const nx_protocol_v3 api = {
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3), .capabilities = NX_INBOUND | NX_HOST_STREAM | NX_HOST_AUTH | NX_HOST_TLS,
        .configure = configure, .release = free, .open = open_session, .close = free,
        .handshake = handshake, .handshake_capacity = 1, .lifecycle = &life
    };
    return &api;
}
