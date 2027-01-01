#ifndef NEXUS_PROTOCOL_INLINE_H
#define NEXUS_PROTOCOL_INLINE_H
/* C headers may be included in the global module fragment of multiple C++
   modules. Give helpers a common C++ inline definition across those imports. */
#ifdef __cplusplus
#define NX_SDK_INLINE inline
#else
#define NX_SDK_INLINE static inline
#endif
#endif
