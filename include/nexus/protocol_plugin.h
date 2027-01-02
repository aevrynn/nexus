#ifndef NEXUS_PROTOCOL_PLUGIN_H
#define NEXUS_PROTOCOL_PLUGIN_H
#include <stddef.h>
#include "protocol_inline.h"
#include <stdint.h>
#include <string.h>
#include "protocol_buffer.h"
#include "protocol_datagram.h"
#include "protocol_identity.h"
#include "protocol_options.h"
#include "protocol_runtime.h"
#ifdef __cplusplus
extern "C" {
#endif

#define NX_PROTOCOL_ABI 4u
#define NX_HOST_ABI 1u
#define NX_INBOUND 1u
#define NX_OUTBOUND 2u
#define NX_DATAGRAMS 4u
#define NX_SOCKS_ADDRESS 8u
#define NX_TRAILING_CRLF 16u
#define NX_ENDPOINT 32u
#define NX_DECODE_IN_PLACE 64u
#define NX_READY 0
#define NX_READ 1
#define NX_WRITE 2
#define NX_MORE 3
#define NX_WAIT 4
#define NX_READ_PREFIX 6
/* encode/decode may finish one direction of a filter. Commit the produced
   bytes first, then relay the unconsumed suffix verbatim. DETACH additionally
   switches this direction from the secure carrier to its underlying stream
   after draining any buffered plaintext. */
#define NX_PASSTHROUGH 8
#define NX_DETACH 9
/* End an inbound handshake locally after emitting any response via NX_WRITE.
   Only allowed with NX_LOCAL_SERVICE. No outbound or route is created. */
#define NX_FINISH 5
#define NX_LOCAL_SERVICE 256u
#define NX_SERVICE 512u
#define NX_HOST_STREAM 1024u
#define NX_HOST_AUTH 2048u
#define NX_HOST_TLS 4096u
#define NX_HOST_QUIC 8192u
#define NX_HOST_QUIC_SERVER 16384u
#define NX_TRANSPORT 32768u
#define NX_TCP 1u
#define NX_UDP 2u

/* TCP host is a domain or binary IP. Family is 0, 4 or 6. Port is host order.
   UDP is a stream association, carrying Nexus UoT frames in both directions. */
typedef struct nx_destination {
    uint8_t network, family, length, host[255];
    uint16_t port;
} nx_destination;

typedef struct nx_io {
    const uint8_t *input;
    size_t available, consumed;
    uint8_t *output;
    size_t capacity, produced;
} nx_io;

#define NX_CRYPTO_ABI 1u
#define NX_AES_128_GCM 1u
#define NX_AES_256_GCM 2u
#define NX_CHACHA20_POLY1305 3u
#define NX_XCHACHA20_POLY1305 4u
#define NX_AEAD_TAG_BYTES 16u

typedef struct nx_aead nx_aead;
typedef struct nx_crypto_v1 {
    uint32_t version, size;
    /* The host owns this reusable key context. The caller must destroy it
       before release returns. Never reuse a nonce under the same key. */
    nx_aead *(*create)(uint32_t algorithm, const uint8_t *key, size_t key_size);
    void (*destroy)(nx_aead *key);
    /* In-place operations on borrowed storage. Seal needs 16 bytes of
       tailroom. Open verifies and removes the tag. Nonce and AAD must be
       disjoint from the output. On failure discard the whole block. */
    int (*seal)(const nx_aead *key, nx_buffer *block, const uint8_t *nonce, size_t nonce_size,
                const uint8_t *aad, size_t aad_size);
    int (*open)(const nx_aead *key, nx_buffer *block, const uint8_t *nonce, size_t nonce_size,
                const uint8_t *aad, size_t aad_size);
    /* RFC 5869. Output (1..8160 bytes) must not overlap any input.
       All operations return 0 on success and -1 on failure. */
    int (*hkdf_sha256)(uint8_t *out, size_t length, const uint8_t *secret, size_t secret_size,
                       const uint8_t *salt, size_t salt_size, const uint8_t *info, size_t info_size);
    void (*cleanse)(uint8_t *data, size_t length);
} nx_crypto_v1;

/* Small inline validator shared by C and C++ plugins. It only inspects the
   advertised table and never calls into the host. */
NX_SDK_INLINE int nx_crypto_v1_has_keys(const nx_crypto_v1 *api) {
    return api && api->version == NX_CRYPTO_ABI &&
           api->size >= offsetof(nx_crypto_v1, destroy) + sizeof(api->destroy) &&
           api->create && api->destroy;
}

NX_SDK_INLINE int nx_crypto_v1_valid(const nx_crypto_v1 *api) {
    return nx_crypto_v1_has_keys(api) &&
           api->size >= offsetof(nx_crypto_v1, cleanse) + sizeof(api->cleanse) &&
           api->seal && api->open && api->hkdf_sha256 && api->cleanse;
}

#define NX_AUTH_ABI 1u
/* Immutable, borrowed through release(). Verify a presented password.
   Never store the candidate or return the configured password. */
typedef struct nx_auth_v1 {
    uint32_t version, size;
    const void *context;
    int (*verify)(const void *context, const uint8_t *candidate, size_t length);
} nx_auth_v1;

struct nx_key_services_v1;
struct nx_protocol_v4;

/* Shared immutable host services. Safe on any worker until release returns.
   Check version and size before use. New services append to this table. */
typedef struct nx_host_v1 {
    uint32_t version, size;
    /* Milliseconds since an unspecified epoch, for elapsed time only. */
    uint64_t (*monotonic_ms)(void);
    /* 0 on success, negative on failure. Discard all output on failure.
       The caller owns the buffer. NULL is valid only for zero length. */
    int (*secure_random)(uint8_t *out, size_t length);
    const nx_crypto_v1 *crypto;
    const nx_runtime_v1 *runtime;
    /* Optional tail. NULL without host-password-file. */
    const nx_auth_v1 *auth;
    /* Check size and NX_RECORD_ABI during configure before using records. */
    uint32_t record_abi;
    const struct nx_key_services_v1 *keys;
    /* Only during configuration. A role may obtain a descriptor for one
       of its explicit, validated dependencies. Cache the returned pointer
       rather than performing lookups in the data path. */
    const struct nx_protocol_v4 *(*dependency)(const struct nx_protocol_v4 *self,
                                               const char *name, uint32_t required);
} nx_host_v1;

#define NX_SERVICE_ABI 1u
#define NX_LOG_INFO 1u
#define NX_LOG_WARN 2u
#define NX_LOG_ERROR 3u

/* Service callbacks run on the management executor. Never block or keep a
   borrowed argument. Emit numeric diagnostics only, never credential data.
   The context and emit function are valid until stop returns. */
typedef void (*nx_service_emit)(void *context, uint32_t level, uint32_t event, uint64_t value);
typedef struct nx_service_v1 {
    uint32_t version, size;
    int (*start)(void *configuration, void *context, nx_service_emit emit);
    void (*poll)(void *configuration, uint64_t monotonic_ms);
    void (*stop)(void *configuration);
    /* Optional passive service, defined in protocol_services.h. */
    const struct nx_service_listener_v2 *listener;
    /* Optional service with its own runtime task scope. */
    const struct nx_service_active_v1 *active;
} nx_service_v1;

NX_SDK_INLINE const struct nx_service_listener_v2 *nx_service_listener(const nx_service_v1 *s) {
    return s && s->version == NX_SERVICE_ABI &&
           s->size >= offsetof(nx_service_v1, listener) + sizeof(s->listener) ? s->listener : NULL;
}

NX_SDK_INLINE const struct nx_service_active_v1 *nx_service_active(const nx_service_v1 *s) {
    return s && s->version == NX_SERVICE_ABI &&
           s->size >= offsetof(nx_service_v1, active) + sizeof(s->active) ? s->active : NULL;
}

/* Module-owned configuration resources. A batch is confined to its
   configuration pass and unwinds in reverse order on the creating thread. A listener group
   may span workers and reloads. The host shares its ownership and passes only
   borrowed pointers to factories in the originating module. No I/O, no
   exceptions. NULL indicates creation failure. Destroy exactly once. */
#define NX_RESOURCE_ABI 1u
#define NX_RESOURCE_BATCH 1u
#define NX_RESOURCE_LISTENERS 2u
typedef struct nx_resource_v1 {
    uint32_t version, size, scope;
    void *(*create)(void);
    void (*destroy)(void *resource);
} nx_resource_v1;

/* Callbacks may use host services but must never block, throw, retain borrowed
   buffers or re-enter the relay. Configurations can be shared across workers. Each session runs
   on one worker. All allocation and destruction stay in the same library. */
/* A host-driven transport starts on an already connected, possibly layered
   stream. The destination is borrowed for open only and NULL on inbound.
   deadline_ms is absolute on host.monotonic_ms, UINT64_MAX if unbounded.
   The existing handshake, principal, result and codec callbacks receive the
   returned state. On NX_READY count may expose decrypted early bytes in
   buffer[0..count). The host delivers these once before the next wire read.
   A successful open has exactly one destroy after all stream I/O drains.
   interrupt is optional. A failed or cancelled handshake calls it once
   before destroy. It must never free the state. */
#define NX_TRANSPORT_ABI 1u
typedef struct nx_transport_v1 {
    uint32_t version, size;
    void *(*open)(const void *configuration, uint32_t role,
                  const nx_destination *destination, uint64_t deadline_ms);
    void (*destroy)(void *state);
    void (*interrupt)(void *state);
    /* Alternative inbound local service. Requires NX_LOCAL_SERVICE and
       lifecycle. The host transfers the already accepted TCP handle and
       quota to the worker scope. Use runtime.tcp and close it when done.
       Return NX_READY to retain the handle, otherwise the host closes it.
       No stream codecs, principal limits or forwarding in this mode. */
    int (*accept_local)(void *configuration, nx_task_scope *scope,
                        uint64_t generation, uint64_t stream);
} nx_transport_v1;

NX_SDK_INLINE int nx_transport_valid(const nx_transport_v1 *t, uint32_t role) {
    if (!t || t->version != NX_TRANSPORT_ABI ||
        t->size < offsetof(nx_transport_v1, accept_local) + sizeof(t->accept_local) ||
        (role != NX_INBOUND && role != NX_OUTBOUND)) return 0;
    if (role == NX_INBOUND && t->accept_local) return 1;
    return t->open && t->destroy;
}

/* Generic configuration for roles without a dedicated options factory.
   Return an immutable configuration owned by the root release hook. */
#define NX_CONFIGURE_EXTENSION "nexus.configure"
#define NX_CONFIGURE_ABI 1u
typedef struct nx_configure_v1 {
    uint32_t version, size;
    void *(*configure)(const nx_host_v1 *host, uint32_t role, const nx_options_v1 *options);
} nx_configure_v1;

NX_SDK_INLINE int nx_configure_valid(const nx_configure_v1 *factory) {
    return factory && factory->version == NX_CONFIGURE_ABI && factory->size >= sizeof(*factory) &&
           factory->configure;
}

/* A setup-only outbound uses the normal host stream and returns it to the
   relay as soon as negotiation succeeds. No per-session object, close hook,
   framing or post-handshake callbacks. The host supplies zeroed, persistent
   scratch words for this exchange only. They may not own resources. The
   same step contract as handshake applies, except NX_READY requires count=0.
   The configuration may be shared across workers. No borrowed pointers may
   survive a step. Hosts without this extension reject the missing open hook. */
#define NX_SETUP_EXTENSION "nexus.setup"
#define NX_SETUP_ABI 2u
#define NX_SETUP_TLS 1u
#define NX_SETUP_PASSWORD 2u
#define NX_SETUP_REMOTE_DOMAIN 4u /* Forward unresolved names when routing permits. */
typedef struct nx_setup_v2 {
    uint32_t version, size;
    uint32_t words; /* 0..8192 uint64_t values, NULL at zero */
    uint32_t requirements; /* NX_SETUP_TLS, NX_SETUP_PASSWORD, NX_SETUP_REMOTE_DOMAIN */
    /* Replaces configure for this outbound. release owns the result.
       NX_SETUP_PASSWORD assigns exactly one digest-only password source. */
    void *(*prepare)(const nx_host_v1 *host, const nx_options_v1 *options);
    int (*step)(const void *configuration, uint64_t *scratch,
                const nx_destination *destination, uint8_t *buffer,
                size_t capacity, size_t received, size_t *count);
} nx_setup_v2;

NX_SDK_INLINE int nx_setup_valid(const nx_setup_v2 *s) {
    return s && s->version == NX_SETUP_ABI &&
        s->size >= offsetof(nx_setup_v2, step) + sizeof(s->step) &&
        s->words <= 8192 && !(s->requirements & ~(NX_SETUP_TLS | NX_SETUP_PASSWORD | NX_SETUP_REMOTE_DOMAIN)) &&
        s->prepare && s->step;
}

/* Fixed-size directory entry. Names are case-sensitive, NUL-terminated
   and namespaced by their publisher. The first two fields of every table
   are uint32_t version and size. The module owns all entries and tables
   for its lifetime. A protocol may offer several versions of a table. */
typedef struct nx_extension {
    const char *name;
    const void *table;
} nx_extension;

/* A dependency names a trusted installed or statically registered module.
   It cannot name a path. The loader binds the complete acyclic dependency
   graph before configuration. No module is started by this declaration. */
typedef struct nx_requirement {
    const char *name;
    uint32_t capabilities;
} nx_requirement;

typedef struct nx_protocol_v4 {
    uint32_t version, size, capabilities;
    /* Reserved v4 slot. Must be NULL. Use NX_CONFIGURE_EXTENSION or a
       typed role factory. Hosts reject the old text callback at load time. */
    void (*reserved_configure)(void);
    void (*release)(void *configuration);
    void *(*open)(const void *configuration);
    void (*close)(void *session);
    /* Start with empty input. NX_READ requests exactly *count bytes, NX_WRITE
       sends *count bytes. NX_READ_PREFIX preserves buffer[0..received) and
       appends one nonempty read up to *count TOTAL bytes. The next callback
       receives the accumulated size. Require received < *count <= capacity.
       NX_READ starts over. NX_WRITE and NX_WAIT reset received to zero.
       NX_READY completes the handshake. A negative return
       rejects it. The inbound fills destination, the outbound receives it.
       NX_WAIT requests *count milliseconds on the host event loop. It does
       not extend the handshake deadline. Resume with received=0 unless the
       operation was cancelled or timed out. Never retain the buffer. */
    int (*handshake)(void *session, nx_destination *destination, uint8_t *buffer,
                     size_t capacity, size_t received, size_t *count);
    /* Optional codecs. NX_READY consumes all input, NX_MORE requests another
       call with the remainder. final marks EOF and may flush pending output.
       A null callback passes bytes through without an intermediate copy. */
    int (*encode)(void *session, nx_io *io, int final);
    /* NX_DECODE_IN_PLACE opts into aliasing input and output. In that
       mode consume the entire chunk and return NX_READY, producing at most
       available bytes. EOF carries no data and cannot flush extra output. */
    int (*decode)(void *session, nx_io *io, int final);
    /* Optional inbound identity, borrowed until the next callback. */
    const char *(*principal)(void *session, size_t *length);
    /* Optional raw response sent after the host resolves an inbound request. */
    int (*result)(void *session, int connected, uint8_t *out, size_t capacity, size_t *written);
    /* Retired packet tables. Keep the v4 offsets and leave both slots NULL.
       Userspace IP endpoints use nexus.ip, optionally nexus.endpoint-control. */
    const void *reserved_endpoint;
    /* Optional maximum scratch space for handshake and result callbacks.
       Zero selects 65536. A smaller value reduces per-connection allocation.
       Append fields only, and read them only if size includes the field. */
    uint32_t handshake_capacity;
    /* Optional growth limit on READ, at most 131072. A zero limit uses
       the initial capacity. The next step sees the expanded storage. */
    uint32_t handshake_limit;
    uint32_t result_capacity;
    /* Optional extensions. Omit a table by setting its pointer to NULL. */
    const nx_stream_v1 *stream;
    const void *reserved_datagram;
    /* Optional library-level selector. The borrowed, length-delimited name
       must match the returned descriptor. Results, including NULL, are
       cached for the process lifetime. No recursive selection. */
    const struct nx_protocol_v4 *(*select_protocol)(const char *name, size_t length);
    /* Optional worker-scoped host tasks. */
    const nx_lifecycle_v1 *lifecycle;
    /* NX_SERVICE only. start is never called during configuration checks.
       On start failure undo partial setup before returning a negative code. */
    const nx_service_v1 *service;
    /* Optional stream receive path, mutually exclusive with decode.
       Fail configure on hosts without record_abi to avoid raw passthrough. */
    const nx_record_v1 *records;
    const nx_resource_v1 *resource; /* optional configuration scope */
    const nx_transport_v1 *transport; /* optional connected stream factory */
    const nx_extension *extensions;
    size_t extension_count;
    /* Stable module identity, independent of the local configuration alias.
       Top-level descriptors must identify their library. The selector can
       return a different named descriptor for a protocol in that library. */
    const char *name;
    const nx_requirement *requires_modules;
    size_t requirement_count;
} nx_protocol_v4;

typedef const nx_protocol_v4 *(*nx_protocol_entry)(void);

/* Safely test a field before reading it. The subtraction form
   avoids wraparound when a malformed descriptor advertises a tiny table. */
NX_SDK_INLINE int nx_protocol_v4_has(const nx_protocol_v4 *api, size_t offset, size_t bytes) {
    return api && offset <= api->size && bytes <= api->size - offset;
}

#define NX_ROLES (NX_INBOUND | NX_OUTBOUND | NX_ENDPOINT | NX_SERVICE | NX_TRANSPORT)

/* Only the current root layout is accepted. Optional capabilities live
   behind independently versioned tables. Never probe a truncated tail. */
NX_SDK_INLINE int nx_protocol_valid(const nx_protocol_v4 *api) {
    if (!api || api->version != NX_PROTOCOL_ABI || api->size < sizeof(*api) ||
        api->reserved_configure || api->reserved_endpoint || api->reserved_datagram ||
        !nx_protocol_name_valid(api->name) ||
        (!(api->capabilities & NX_ROLES) && !api->select_protocol) ||
        (api->extension_count && !api->extensions) ||
        api->extension_count > SIZE_MAX / sizeof(nx_extension) ||
        (api->requirement_count && !api->requires_modules) ||
        api->requirement_count > SIZE_MAX / sizeof(nx_requirement)) return 0;
    for (size_t i = 0; i < api->requirement_count; ++i) {
        const nx_requirement *r = api->requires_modules + i;
        if (!nx_protocol_name_valid(r->name) || !r->capabilities) return 0;
        for (size_t j = 0; j < i; ++j)
            if (!strcmp(r->name, api->requires_modules[j].name)) return 0;
    }
    for (size_t i = 0; i < api->extension_count; ++i) {
        const nx_extension *e = api->extensions + i;
        if (!e->name || !*e->name || !e->table) return 0;
        uint32_t header[2];
        memcpy(header, e->table, sizeof(header));
        if (!header[0] || header[1] < sizeof(header)) return 0;
        for (size_t j = 0; j < i; ++j) {
            const nx_extension *prior = api->extensions + j;
            if (!strcmp(e->name, prior->name) && !memcmp(e->table, prior->table, sizeof(uint32_t))) return 0;
        }
    }
    return 1;
}

/* Resolve only at registration. Validate required callbacks with the typed
   table helper and cache the result. Never scan the directory per packet. */
NX_SDK_INLINE const void *nx_protocol_extension(const nx_protocol_v4 *api, const char *name, uint32_t version) {
    if (!api || api->version != NX_PROTOCOL_ABI || !name || !*name ||
        !nx_protocol_v4_has(api, offsetof(nx_protocol_v4, extension_count), sizeof(api->extension_count)) ||
        !api->extensions || api->extension_count > SIZE_MAX / sizeof(nx_extension)) return NULL;
    for (size_t i = 0; i < api->extension_count; ++i) {
        const nx_extension *entry = &api->extensions[i];
        if (!entry->name || !entry->table || strcmp(name, entry->name)) continue;
        uint32_t header[2];
        memcpy(header, entry->table, sizeof(header));
        if (header[0] == version && header[1] >= sizeof(header)) return entry->table;
    }
    return NULL;
}

NX_SDK_INLINE const nx_configure_v1 *nx_protocol_configure(const nx_protocol_v4 *api) {
    return (const nx_configure_v1 *)nx_protocol_extension(api, NX_CONFIGURE_EXTENSION, NX_CONFIGURE_ABI);
}

NX_SDK_INLINE const nx_setup_v2 *nx_protocol_setup(const nx_protocol_v4 *api) {
    return (const nx_setup_v2 *)nx_protocol_extension(api, NX_SETUP_EXTENSION, NX_SETUP_ABI);
}

/* A listener in the same descriptor may have its own admission extension.
   The setup path never allocates a session or calls the stream codecs. */
NX_SDK_INLINE int nx_setup_role_valid(const nx_protocol_v4 *api, const nx_setup_v2 *setup) {
    return api && api->version == NX_PROTOCOL_ABI && api->size >= sizeof(*api) &&
           (api->capabilities & NX_OUTBOUND) && nx_setup_valid(setup) && api->release &&
           api->handshake_capacity <= 65536 && !api->stream && !api->records &&
           !api->encode && !api->decode && !api->open && !api->close &&
           !api->result && !api->principal && !(api->capabilities & NX_DECODE_IN_PLACE) &&
           !api->transport && !api->handshake;
}

NX_SDK_INLINE const nx_resource_v1 *nx_protocol_resource(const nx_protocol_v4 *api, uint32_t scope) {
    if (!api || api->version != NX_PROTOCOL_ABI ||
        !nx_protocol_v4_has(api, offsetof(nx_protocol_v4, resource), sizeof(api->resource))) return NULL;
    const nx_resource_v1 *r = api->resource;
    if (!r || r->version != NX_RESOURCE_ABI ||
        r->size < offsetof(nx_resource_v1, destroy) + sizeof(r->destroy) ||
        (scope != NX_RESOURCE_BATCH && scope != NX_RESOURCE_LISTENERS) ||
        r->scope != scope || !r->create || !r->destroy) return NULL;
    return r;
}

#ifdef _WIN32
#define NX_PROTOCOL_EXPORT __declspec(dllexport)
#else
#define NX_PROTOCOL_EXPORT __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
/* Bundled C++ modules and external providers use the same immutable
   descriptor. The loader uses nx_protocol_entry. Let the definition
   declare the symbol so dllexport appears on its first declaration. */
#ifdef NEXUS_STATIC_PLUGIN
#define NX_PLUGIN_ENTRY(id) extern "C" auto nx_builtin_##id() -> nx_protocol_v4 const*
#else
#define NX_PLUGIN_ENTRY(id) extern "C" NX_PROTOCOL_EXPORT auto nexus_protocol() -> nx_protocol_v4 const*
#endif
#endif
#ifdef __cplusplus
}
#endif
#endif
