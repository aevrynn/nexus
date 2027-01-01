#ifndef NEXUS_PROTOCOL_CONTROL_H
#define NEXUS_PROTOCOL_CONTROL_H
#include "protocol_plugin.h"
#include "protocol_options.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A management operation on a fresh ordered stream. The host owns resolution,
   dialing, deadlines, partial I/O and cancellation. The service owns commands,
   credentials, reply parsing and policy. It never blocks or starts an I/O loop. */
#define NX_CONTROL_EXTENSION "nexus.control"
#define NX_CONTROL_ABI 1u
#define NX_CONTROL_QUERY_STATUS 1u
#define NX_CONTROL_REFRESH_IDENTITY 2u
#define NX_CONTROL_PROGRESS 1u

typedef struct nx_control_stream {
    void *session;
    nx_option_text host; /* borrowed until close */
    uint16_t port;
} nx_control_stream;

typedef struct nx_control_result {
    nx_option_text output;
    const char *error; /* immutable diagnostic, never peer text or credentials */
    uint32_t code, flags, progress; /* progress is 0..100 when flagged */
} nx_control_result;

typedef struct nx_control_v1 {
    uint32_t version, size, actions, max_reply;
    /* Replaces configure for this service. Use root service start/stop and
       release. Stop only after a successful start, release even on failure.
       Preparation borrows options only until return and performs no I/O. */
    int (*prepare)(const nx_options_v1 *options, void **configuration);
    /* One advertised action, optionally a module-defined status key. Call
       only while started. On success return NULL and a module-owned session.
       A failure returns a diagnostic without transferring ownership. */
    const char *(*open)(const void *configuration, uint32_t action, nx_option_text key,
                        nx_control_stream *stream);
    /* Start empty. NX_WRITE lends nonempty output until the next call or
       close. Complete the entire write before resuming with an empty prefix.
       Never log or retain output. NX_READ_PREFIX requests one more nonempty
       read appended to prefix up to max_reply, or a final call with eof=1.
       NX_READY completes with a result. A negative return terminates with
       error and optionally a peer status code. Input is borrowed per call. */
    int (*step)(void *session, nx_option_text prefix, int eof, nx_control_result *result);
    /* After all I/O drains, close once on every path including cancellation.
       Stop prevents new opens. Close existing sessions before root release. */
    void (*close)(void *session);
} nx_control_v1;

NX_SDK_INLINE const nx_control_v1 *nx_protocol_control(const nx_protocol_v4 *api) {
    return (const nx_control_v1 *)nx_protocol_extension(api, NX_CONTROL_EXTENSION, NX_CONTROL_ABI);
}

NX_SDK_INLINE int nx_control_valid(const nx_control_v1 *control) {
    return control && control->version == NX_CONTROL_ABI && control->size >= sizeof(*control) &&
        control->actions && control->max_reply && control->prepare && control->open &&
        control->step && control->close;
}

#ifdef __cplusplus
}
#endif
#endif
