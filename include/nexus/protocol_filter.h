#ifndef NEXUS_PROTOCOL_FILTER_H
#define NEXUS_PROTOCOL_FILTER_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NX_FILTER_CODEC 262144u
#define NX_FILTER_ABI 1u
#define NX_FILTER_OK 0
#define NX_FILTER_IGNORE 1
#define NX_FILTER_CLOSED 2
#define NX_FILTER_LENGTH (-1)
#define NX_FILTER_VERSION (-2)
#define NX_FILTER_STATE (-3)
#define NX_FILTER_AUTH (-4)

/* One zero-initialized state per Snell direction. The caller owns the key,
   nonces and AEAD processing. Pass only authenticated seven-byte headers to
   read, except in raw mode. read transitions to BODY or EOF. Call finish
   after verifying the body, resume only after EOF. Discard the state on
   authentication errors. No pointers are retained. */
#define NX_SNELL_LEGACY 0u
#define NX_SNELL_SHAPED 1u
#define NX_SNELL_UNSHAPED 2u
#define NX_SNELL_RAW 3u
#define NX_SNELL_HEADER 0u
#define NX_SNELL_BODY 1u
#define NX_SNELL_EOF 2u
#define NX_SNELL_FAILED 3u

typedef struct nx_snell_state {
    uint32_t sequence, body_size;
    uint16_t padding, payload;
    uint8_t phase;
} nx_snell_state;

typedef struct nx_snell_filter {
    int (*write)(nx_snell_state *, uint32_t mode, uint8_t *header, size_t padding, size_t payload);
    int (*read)(nx_snell_state *, uint32_t mode, const uint8_t *header);
    int (*finish)(nx_snell_state *, size_t body_size);
    int (*resume)(nx_snell_state *);
} nx_snell_filter;

/* The host supplies one seeded running HMAC context per direction.
   For writes, generate and chain a four-byte tag. For reads, verify
   the borrowed tag and chain it only on success. Return zero on success.
   A failed verification invalidates that context. During cutover supply
   a temporary clone and commit it only on NX_FILTER_OK. */
typedef int (*nx_shadowtls_sign)(void *, const uint8_t *, size_t, uint8_t *tag);
typedef int (*nx_shadowtls_verify)(void *, const uint8_t *, size_t, const uint8_t *tag, int chain);
typedef struct nx_shadowtls_filter {
    /* Writes complete records into a disjoint buffer of length
       size + 9 * ceil(size / 16384). No storage survives the call. */
    int (*write)(void *context, nx_shadowtls_sign, const uint8_t *input, size_t size,
                 uint8_t *output, size_t capacity);
    /* A successful read exposes the input after its nine-byte prefix.
       Optional ignore checks remaining handshake records before data.
       Discard ignore once a data record is accepted. */
    int (*read)(void *context, void *ignore, nx_shadowtls_verify, const uint8_t *record,
                size_t size, int cutover);
} nx_shadowtls_filter;

typedef struct nx_filter_v1 {
    uint32_t version, size;
    const char *name;
    const nx_snell_filter *snell;
    const nx_shadowtls_filter *shadowtls;
} nx_filter_v1;

static inline int nx_filter_valid(const nx_filter_v1 *api) {
    if (!api || api->version != NX_FILTER_ABI || api->size < sizeof(nx_filter_v1) || !api->name)
        return 0;
    if (api->snell)
        return !api->shadowtls && api->snell->write && api->snell->read &&
               api->snell->finish && api->snell->resume;
    return api->shadowtls && api->shadowtls->write && api->shadowtls->read;
}
#ifdef __cplusplus
}
#endif
#endif
