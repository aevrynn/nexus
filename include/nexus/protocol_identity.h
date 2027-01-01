#ifndef NEXUS_PROTOCOL_IDENTITY_H
#define NEXUS_PROTOCOL_IDENTITY_H
#include <stddef.h>
#include "protocol_inline.h"
#ifdef __cplusplus
extern "C" {
#endif

/* Module identities and named selectors are portable leaf names. A KDL
   library alias is local to the document and need not match the identity. */
NX_SDK_INLINE int nx_protocol_id_valid(const char *id, size_t length) {
    if (!id || !length || length > 255) return 0;
    for (size_t i = 0; i < length; ++i) {
        const unsigned char c = (unsigned char)id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_')) return 0;
    }
    return 1;
}

NX_SDK_INLINE int nx_protocol_name_valid(const char *id) {
    if (!id) return 0;
    size_t n = 0;
    while (n < 256 && id[n]) ++n;
    return nx_protocol_id_valid(id, n);
}

#ifdef __cplusplus
}
#endif
#endif
