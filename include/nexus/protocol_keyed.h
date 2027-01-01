#ifndef NEXUS_PROTOCOL_KEYED_H
#define NEXUS_PROTOCOL_KEYED_H
#include "protocol_plugin.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Credential-backed filters on a connected stream. Keys are borrowed only
   while prepare runs. A filter can use the same configuration for packets
   on a connected datagram path. The host owns neither session state nor
   key ordering, record layouts, replay windows or sequence numbers. */
#define NX_KEYED_EXTENSION "nexus.keyed"
#define NX_KEYED_ABI 1u
#define NX_KEY_SERVICES_ABI 1u
#define NX_KEY_AUTH_FAILED (-2)
#define NX_SHA384 3u
#define NX_SHA512 4u
#define NX_SHA1 5u
#define NX_PACKET_FILTER_ABI 1u
#define NX_PACKET_DROP 1
#define NX_PACKET_STREAM 1u
#define NX_PACKET_NATIVE 2u
#define NX_PACKET_UOT 4u
#define NX_PACKET_BY_FAMILY 8u

typedef struct nx_key_view {
    const uint8_t *data;
    size_t size;
} nx_key_view;

typedef struct nx_block_key nx_block_key;
typedef struct nx_hmac_sha1 nx_hmac_sha1;
typedef struct nx_mlkem nx_mlkem;
typedef struct nx_signing_key nx_signing_key;

#define NX_SIGNING_ABI 1u
#define NX_KEY_ED25519 1u
#define NX_KEY_P256 2u
#define NX_KEY_RSA 3u
#define NX_RSA_MAX_BYTES 1024u

/* Unsigned big-endian integers. iqmp is the inverse of q modulo p. */
typedef struct nx_rsa_parts {
    nx_key_view n, e, d, p, q, iqmp;
} nx_rsa_parts;

/* Imports copy the key and borrow no input past the call. A key may sign
   concurrently on multiple workers. Destroy it once after the last user.
   Output buffers must be empty and disjoint from all other inputs/outputs.
   Failed operations leave their lengths unchanged. */
typedef struct nx_signing_v1 {
    uint32_t version, size;
    nx_signing_key *(*from_pem)(nx_key_view pem, nx_key_view passphrase);
    /* A 32-byte Ed25519 seed or a 32-byte big-endian P-256 scalar. */
    nx_signing_key *(*from_raw)(uint32_t kind, nx_key_view secret);
    /* RSA keys must have a 2048..8192 bit modulus. */
    nx_signing_key *(*from_rsa)(const nx_rsa_parts *parts);
    void (*destroy)(nx_signing_key *key);
    /* Returns NX_KEY_* or -1. Ed25519 is raw (32 bytes), P-256 is an
       uncompressed point (65 bytes). RSA uses the unsigned big-endian
       modulus and exponent. The exponent is empty for other key types. */
    int (*public_key)(const nx_signing_key *key, nx_buffer *data, nx_buffer *exponent);
    /* Supply the original message. Ed25519 takes hash 0. P-256 takes
       NX_SHA256 and uses a 64-byte IEEE P1363 signature (r || s). RSA
       uses PKCS#1 v1.5 with NX_SHA256 or NX_SHA512. Zero means success. */
    int (*sign)(const nx_signing_key *key, uint32_t hash, nx_key_view message, nx_buffer *signature);
    int (*verify)(uint32_t kind, uint32_t hash, nx_key_view data, nx_key_view exponent,
                  nx_key_view message, nx_key_view signature);
} nx_signing_v1;

/* Shared by all workers. Views are borrowed for one call. NULL is valid for
   an empty slice. Unless specified, integer operations return zero on success
   and -1 on failure. Discard outputs on failure. Destroy every live handle
   through its creating table before release returns. */
typedef struct nx_key_services_v1 {
    uint32_t version, size;
    /* Process-wide base services. Use the original configuration host for
       instance-specific capabilities such as runtime and auth. */
    const nx_host_v1 *host;
    /* Unix time in seconds, negative on failure. Monotonic time is used for
       expiration only. unique_id produces distinct values within a process. */
    int64_t (*wall_seconds)(void);
    int64_t (*monotonic_ns)(void);
    int (*unique_id)(uint64_t *out);
    /* Constant time for a fixed size. Returns 1 if equal, 0 otherwise. */
    int (*equal)(const uint8_t *, const uint8_t *, size_t);
    /* Hash input, or derive from context and input. Empty context means
       ordinary BLAKE3. Input slices are concatenated without a staging copy. */
    int (*blake3)(const char *context, size_t context_size, nx_key_view first,
                  nx_key_view second, uint8_t *output, size_t size);
    /* AES block key, 16, 24 or 32 bytes. encrypt must be 0 or 1. */
    nx_block_key *(*aes)(const uint8_t *key, size_t size, int encrypt);
    void (*destroy_aes)(nx_block_key *key);
    int (*block)(const nx_block_key *key, const uint8_t input[16], uint8_t output[16]);
    /* Use keys created by host->crypto. Output size includes the 16-byte
       tag on seal and excludes it on open. Sizes must match exactly. Input
       and output are disjoint or start at the same byte. Nonce and AAD are
       disjoint from output. With a nonempty prefix, seal_parts requires
       data disjoint from output. It writes one contiguous record.
       open_to returns NX_KEY_AUTH_FAILED for authentication failure. */
    int (*seal_parts)(const nx_aead *key, nx_key_view nonce, nx_key_view prefix,
                      nx_key_view data, uint8_t *output, size_t size);
    int (*seal_to)(const nx_aead *key, nx_key_view nonce, nx_key_view data,
                   nx_key_view aad, uint8_t *output, size_t size);
    int (*open_to)(const nx_aead *key, nx_key_view nonce, nx_key_view data,
                   nx_key_view aad, uint8_t *output, size_t size);
    int (*blake2b_256)(nx_key_view first, nx_key_view second, uint8_t output[32]);
    int (*siphash24)(const uint8_t key[16], nx_key_view data, uint64_t *output);
    /* Compatibility fingerprint only. */
    int (*md5_fingerprint)(nx_key_view input, uint8_t output[16]);
    /* NX_SHA224, NX_SHA256, NX_SHA384, NX_SHA512 and legacy NX_SHA1.
       Output length must match the algorithm. Hash first followed by second. */
    int (*digest)(uint32_t algorithm, nx_key_view first, nx_key_view second,
                  uint8_t *output, size_t size);
    int (*hmac)(uint32_t algorithm, nx_key_view key, nx_key_view first, nx_key_view second,
                uint8_t *output, size_t size);
    /* Legacy streaming HMAC. The optional digest takes a snapshot after
       appending data. A failed update invalidates the stream. */
    nx_hmac_sha1 *(*hmac_sha1)(nx_key_view key);
    nx_hmac_sha1 *(*hmac_sha1_clone)(const nx_hmac_sha1 *state);
    int (*hmac_sha1_update)(nx_hmac_sha1 *state, nx_key_view data, uint8_t *digest20_or_null);
    void (*hmac_sha1_destroy)(nx_hmac_sha1 *state);
    /* Never reuse a Poly1305 one-time key. */
    int (*poly1305)(const uint8_t one_time_key[32], nx_key_view data, uint8_t tag[16]);
    int (*x25519_public)(const uint8_t private_key[32], uint8_t public_key[32]);
    int (*x25519)(const uint8_t private_key[32], const uint8_t peer[32], uint8_t shared[32]);
    /* FIPS 203 seed d || z. Decapsulation uses implicit rejection. */
    nx_mlkem *(*mlkem768_private_from_seed)(const uint8_t seed[64]);
    void (*mlkem768_destroy)(nx_mlkem *key);
    int (*mlkem768_public_key)(const nx_mlkem *key, uint8_t public_key[1184]);
    int (*mlkem768_encapsulate)(const uint8_t public_key[1184], uint8_t ciphertext[1088],
                                uint8_t shared[32]);
    int (*mlkem768_decapsulate)(const nx_mlkem *key, const uint8_t ciphertext[1088],
                                uint8_t shared[32]);
    /* Numeric addresses only. parse_ip returns family 4 or 6 and writes
       4 or 16 network-order bytes. format_ip NUL-terminates and returns
       the length excluding NUL. Both return -1 on error. */
    int (*parse_ip)(const char *text, size_t size, uint8_t output[16]);
    int (*format_ip)(uint8_t family, const uint8_t *address, char *text, size_t capacity);
    /* AES-CTR, starting at the supplied big-endian counter. Input and output
       have equal length. Use disjoint buffers or the same start address.
       The caller owns the counter ranges and must never reuse them. */
    int (*aes_ctr)(const uint8_t *key, size_t key_size, const uint8_t iv[16],
                   nx_key_view data, uint8_t *output);
    /* RFC 2246 section 5, for protocols requiring the original TLS PRF.
       Secret and output must be nonempty. Keep output disjoint from input. */
    int (*tls10_prf)(nx_key_view secret, nx_key_view label, nx_key_view seed,
                     uint8_t *output, size_t size);
    /* Separate 16-byte tag for protocols with a non-trailing tag. Output
       has data.size bytes. The tag must be disjoint from all other buffers.
       Otherwise the aliasing and error rules of seal_to and open_to apply. */
    int (*seal_detached)(const nx_aead *key, nx_key_view nonce, nx_key_view data,
                         nx_key_view aad, uint8_t *output, uint8_t tag[16]);
    int (*open_detached)(const nx_aead *key, nx_key_view nonce, nx_key_view data,
                         nx_key_view aad, uint8_t *output, const uint8_t tag[16]);
    /* IETF ChaCha20. Output is data.size bytes, in place or disjoint.
       Keep the nonce and key disjoint from output. Never reuse a block
       under the same key and nonce. The counter must not wrap. */
    int (*chacha20)(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                    nx_key_view data, uint8_t *output);
    const nx_signing_v1 *signing;
} nx_key_services_v1;

NX_SDK_INLINE int nx_key_services_base_valid(const nx_key_services_v1 *s) {
    return s && s->version == NX_KEY_SERVICES_ABI &&
        s->size >= offsetof(nx_key_services_v1, open_to) + sizeof(s->open_to) &&
        s->host && s->host->version == NX_HOST_ABI &&
        s->host->size >= offsetof(nx_host_v1, record_abi) + sizeof(s->host->record_abi) &&
        nx_crypto_v1_valid(s->host->crypto) && s->host->secure_random &&
        s->wall_seconds && s->monotonic_ns && s->unique_id && s->equal &&
        s->blake3 && s->aes && s->destroy_aes && s->block && s->seal_parts &&
        s->seal_to && s->open_to;
}

NX_SDK_INLINE int nx_key_services_valid(const nx_key_services_v1 *s) {
    return nx_key_services_base_valid(s) &&
        s->size >= offsetof(nx_key_services_v1, tls10_prf) + sizeof(s->tls10_prf) &&
        s->blake2b_256 && s->siphash24 &&
        s->md5_fingerprint && s->digest && s->hmac && s->hmac_sha1 &&
        s->hmac_sha1_clone && s->hmac_sha1_update && s->hmac_sha1_destroy &&
        s->poly1305 && s->x25519_public && s->x25519 &&
        s->mlkem768_private_from_seed && s->mlkem768_destroy &&
        s->mlkem768_public_key && s->mlkem768_encapsulate && s->mlkem768_decapsulate &&
        s->parse_ip && s->format_ip && s->aes_ctr && s->tls10_prf;
}

NX_SDK_INLINE int nx_key_services_has_detached(const nx_key_services_v1 *s) {
    return nx_key_services_valid(s) &&
        s->size >= offsetof(nx_key_services_v1, open_detached) + sizeof(s->open_detached) &&
        s->seal_detached && s->open_detached;
}

NX_SDK_INLINE int nx_key_services_has_chacha20(const nx_key_services_v1 *s) {
    return nx_key_services_valid(s) &&
        s->size >= offsetof(nx_key_services_v1, chacha20) + sizeof(s->chacha20) && s->chacha20;
}

NX_SDK_INLINE const nx_signing_v1 *nx_key_signing(const nx_key_services_v1 *s) {
    const nx_signing_v1 *p;
    if (!nx_key_services_valid(s) ||
        s->size < offsetof(nx_key_services_v1, signing) + sizeof(s->signing)) return NULL;
    p = s->signing;
    return p && p->version == NX_SIGNING_ABI &&
        p->size >= offsetof(nx_signing_v1, verify) + sizeof(p->verify) &&
        p->from_pem && p->from_raw && p->from_rsa && p->destroy &&
        p->public_key && p->sign && p->verify ? p : NULL;
}

NX_SDK_INLINE const nx_key_services_v1 *nx_host_keys(const nx_host_v1 *host) {
    return host && host->version == NX_HOST_ABI &&
        host->size >= offsetof(nx_host_v1, keys) + sizeof(host->keys) &&
        nx_key_services_valid(host->keys) ? host->keys : NULL;
}

/* One association per open, one worker. The host routes one complete
   addressed frame at a time. encode has room for min(65535, length+overhead).
   decode owns the input window only for this call and may replace its view
   with a shorter authenticated frame. NX_PACKET_DROP discards one datagram
   without ending the association. A negative status terminates it. */
typedef struct nx_packet_filter_v1 {
    uint32_t version, size;
    uint32_t framing, overhead; /* NX_SOCKS_ADDRESS and NX_TRAILING_CRLF */
    void *(*open)(const void *config);
    void (*destroy)(void *state);
    int (*encode)(void *state, const uint8_t *input, size_t length, nx_buffer *wire);
    int (*decode)(void *state, nx_buffer *wire);
} nx_packet_filter_v1;

NX_SDK_INLINE int nx_packet_filter_valid(const nx_packet_filter_v1 *p) {
    return p && p->version == NX_PACKET_FILTER_ABI && p->size >= sizeof(*p) &&
        !(p->framing & ~(NX_SOCKS_ADDRESS | NX_TRAILING_CRLF)) &&
        p->overhead <= 65535 && p->open && p->destroy && p->encode && p->decode;
}

typedef struct nx_keyed_v1 {
    uint32_t version, size;
    /* mode is zero (TCP only), NX_PACKET_STREAM, or NX_PACKET_NATIVE.
       The returned configuration owns its key material through release.
       Only the service table lives beyond prepare. */
    void *(*prepare)(const nx_key_services_v1 *services, uint32_t role, uint32_t mode,
                     const char *options, size_t length, const nx_key_view *keys, size_t count);
    /* Optional first receive record. If present it is mandatory even before
       EOF. Its header and decoder replace records for exactly one record. */
    const nx_record_v1 *(*first_record)(const void *configuration);
    const nx_packet_filter_v1 *packets;
    uint32_t modes; /* optional NX_PACKET_UOT and NX_PACKET_BY_FAMILY */
    /* The options and resource are borrowed. NX_RESOURCE_BATCH is available
       only for this configuration pass. References kept by a configuration
       must have their own ownership. NX_RESOURCE_LISTENERS is shared by the
       same descriptor across active and draining inbound generations. */
    void *(*configure)(const nx_key_services_v1 *services, uint32_t role, uint32_t mode,
                       const nx_options_v1 *options, void *resource);
} nx_keyed_v1;

NX_SDK_INLINE const nx_keyed_v1 *nx_protocol_keyed(const nx_protocol_v4 *api) {
    return (const nx_keyed_v1 *)nx_protocol_extension(api, NX_KEYED_EXTENSION, NX_KEYED_ABI);
}
NX_SDK_INLINE int nx_keyed_valid(const nx_keyed_v1 *p) {
    return p && p->version == NX_KEYED_ABI && p->size >= sizeof(*p) && (p->prepare || p->configure) &&
        !(p->modes & ~(NX_PACKET_STREAM | NX_PACKET_NATIVE | NX_PACKET_UOT | NX_PACKET_BY_FAMILY)) &&
        (!(p->modes & NX_PACKET_UOT) || (p->modes & NX_PACKET_STREAM)) &&
        (!(p->modes & NX_PACKET_BY_FAMILY) || (p->modes & NX_PACKET_NATIVE)) &&
        ((p->modes & NX_PACKET_NATIVE) ? nx_packet_filter_valid(p->packets) : !p->packets);
}

#ifdef __cplusplus
}
#endif
#endif
