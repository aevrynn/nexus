#ifndef NEXUS_PROTOCOL_TLS_AUTH_H
#define NEXUS_PROTOCOL_TLS_AUTH_H
#include "protocol_keyed.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NX_TLS_AUTH_EXTENSION "nexus.tls.auth"
#define NX_TLS_AUTH_ABI 1u
/* Permit Web PKI verification for a cover connection. The host may finish
   that handshake, but must never expose an unverified application stream. */
#define NX_TLS_AUTH_COVER 10
#define NX_TLS_AUTH_TRANSCRIPT 1u

typedef struct nx_tls_auth_services_v1 {
    uint32_t version, size;
    const nx_key_services_v1 *keys;
    int (*hmac_parts)(uint32_t, nx_key_view key, const nx_key_view *, size_t, uint8_t *, size_t);
    /* Inspect an Ed25519 leaf, optionally copying the exact-sized extension
       identified by a NUL-terminated dotted OID. Outputs are caller-owned. */
    int (*inspect_ed25519)(nx_key_view certificate, uint8_t public_key[32], uint8_t signature[64],
                           const char *oid, uint8_t *extension, size_t extension_size);
    void *(*mldsa65_signer)(const uint8_t seed[32]);
    void *(*mldsa65_verifier)(nx_key_view);
    void (*release_signer)(void *);
    void (*release_verifier)(void *);
    int (*sign_mldsa65)(const void *, nx_key_view message, uint8_t *, size_t);
    int (*verify_mldsa65)(const void *, nx_key_view message, nx_key_view signature);
} nx_tls_auth_services_v1;

typedef struct nx_tls_auth_plan {
    uint32_t flags;
    uint8_t session_id_size;
    uint8_t certificate_extension_oid_size;
    uint16_t signature_scheme;
    uint16_t certificate_extension_size;
    char certificate_extension_oid[32];
} nx_tls_auth_plan;

typedef struct nx_tls_peer_hello {
    nx_key_view wire; /* handshake header and body, relative to the transcript */
    nx_key_view session_id;
    nx_option_text server_name;
    nx_key_view x25519_public;
} nx_tls_peer_hello;

/* The ephemeral private share is borrowed only while client_start runs. */
typedef int (*nx_tls_auth_agree)(const void *, const uint8_t peer[32], uint8_t shared[32]);

typedef struct nx_tls_auth_v1 {
    uint32_t version, size;
    /* Configure a generation. Every connection state drains before release.
       Option/file views are borrowed. An inbound provider is bound to the
       actual certificate template before it may accept connections. */
    void *(*configure)(const nx_tls_auth_services_v1 *, const nx_options_v1 *, int client, nx_tls_auth_plan *);
    void (*release)(void *profile);
    int (*bind_certificate)(void *profile, nx_key_view der);
    void (*close)(void *session);
    void *(*client_start)(const void *profile, nx_key_view hello, uint64_t wall_seconds,
                          const void *ephemeral, nx_tls_auth_agree, uint8_t *session_id, size_t);
    /* Only the authentication policy is performed here. TLS owns record,
       transcript, CertificateVerify and Finished verification. */
    int (*verify_leaf)(const void *session, nx_key_view der, nx_key_view client_hello, nx_key_view server_hello);
    /* NX_READY installs one state, NX_TLS_AUTH_COVER requests byte-exact
       fallback, negative closes the transport. All views are borrowed. */
    int (*accept_hello)(void *profile, const nx_tls_peer_hello *, uint64_t wall_seconds, void **session);
    /* Update the credential's DER bytes in place. The host retains the TLS
       signing key and calls this once, before emitting the certificate. */
    int (*write_leaf)(const void *session, uint8_t *der, size_t,
                      nx_key_view client_hello, nx_key_view server_hello);
    /* Optional request to send only after Web PKI authenticated a cover
       connection. Host provides authority and negotiated ALPN as borrowed
       text, retains the output through the write, and then closes TLS. */
    size_t (*cover_request)(const void *profile, nx_option_text authority, nx_option_text alpn,
                            uint8_t *output, size_t capacity);
} nx_tls_auth_v1;

NX_SDK_INLINE const nx_tls_auth_v1 *nx_protocol_tls_auth(const nx_protocol_v4 *api) {
    return (const nx_tls_auth_v1 *)nx_protocol_extension(api, NX_TLS_AUTH_EXTENSION, NX_TLS_AUTH_ABI);
}

NX_SDK_INLINE int nx_tls_auth_valid(const nx_tls_auth_v1 *api) {
    return api && api->version == NX_TLS_AUTH_ABI && api->size >= sizeof(*api) && api->configure &&
        api->release && api->bind_certificate && api->close && api->client_start && api->verify_leaf &&
        api->accept_hello && api->write_leaf;
}

#ifdef __cplusplus
}
#endif
#endif
