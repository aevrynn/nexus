#ifndef NEXUS_PROTOCOL_HTTP_H
#define NEXUS_PROTOCOL_HTTP_H
#include "protocol_plugin.h"
#include "protocol_options.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The pseudo-fields are separate. headers holds ordinary fields in arrival
   order, including duplicates. Input views are borrowed for one call.
   A body may contain binary data. version is 1, 2 or 3, status 0 on requests. */
typedef struct nx_http_text {
    const char *data;
    size_t size;
} nx_http_text;
typedef struct nx_http_field {
    nx_http_text name, value;
} nx_http_field;
typedef struct nx_http_message {
    nx_http_text method, target, authority, scheme, protocol;
    const nx_http_field *headers;
    size_t count;
    nx_http_text body;
    uint64_t length;
    uint16_t status;
    uint8_t version, secure, remote_end, has_length, close;
} nx_http_message;

#define NX_HTTP_STREAM_EXTENSION "nexus.http.stream"
#define NX_HTTP_STREAM_ABI 1u
#define NX_HTTP_H2 1u
#define NX_HTTP_H3 2u

/* Authentication belongs to the configured HTTP transport. The module
   selects the field and decides when authentication is required. verify
   returns an empty view on rejection, otherwise a stable principal name.
   Credentials, including the prepared client header, live through release. */
typedef struct nx_http_basic {
    const void *context;
    nx_http_text (*verify)(const void *context, nx_http_text field);
    nx_http_text authorization;
} nx_http_basic;

typedef struct nx_http_config {
    uint32_t version, size, role, versions; /* NX_HTTP_H2 / NX_HTTP_H3 mask */
    const nx_options_v1 *options;
    nx_http_basic basic;
    size_t native_bytes;
} nx_http_config;

/* Setup sizes describe the largest output of one step. The host owns
   header and text scratch and can reuse it after submitting the message.
   Write buffers provide expansion extra bytes. With nonzero frame_bytes,
   the reserve is limited to ceil(input/frame_bytes) * frame_overhead.
   Read filters never grow. Receive windows are client-only and either
   both zero (transport defaults) or both set. A listener may bound its
   HTTP/1 prefix before issuing a local reply. Zero uses the host limit. */
typedef struct nx_http_plan {
    uint32_t fields, bytes, expansion, frame_bytes, frame_overhead;
    uint32_t reused_open_ms, handshake_ms, io_ms, close_ms, pool_idle_ms;
    size_t stream_window, connection_window;
    uint32_t h1_prefix_bytes;
    uint8_t h3_datagrams; /* advertise HTTP/3 datagrams on a listener */
} nx_http_plan;

/* Initially zero. Only the module interprets these words. Larger or
   nontrivial state may be owned in context. This record can move between
   calls. Never retain its address or pointers into borrowed request data.
   Calls for a single session are serialized. Different sessions may use
   the same instance concurrently. Optional close runs once on teardown,
   including after a failed START, before release destroys the instance. */
typedef struct nx_http_session {
    uint64_t words[2];
    void *context;
} nx_http_session;

typedef struct nx_http_output {
    nx_http_field *fields;
    char *storage;
    nx_http_message message;
    nx_http_text principal, destination; /* principal must live through release */
    nx_http_text reason; /* optional HTTP/1 reason phrase */
    uint8_t filter;
} nx_http_output;

/* Client START receives the target authority and returns REQUEST with
   the request headers. RESPONSE receives the remote headers and returns
   RELAY on success. A server START receives the request headers. HTTP/1
   offers a possibly incomplete prefix for LOCAL only. HTTP/2 and HTTP/3
   accept ADMIT with destination and optional principal. The host checks
   destination, quota and identity, then reports ADMITTED or DENIED.
   ADMITTED carries ordered when routing may need the first body bytes.
   Return DIAL and REPLY once each, in either order, to reach RELAY.
   DIAL yields DIALED or DENIED, REPLY yields REPLIED. Set filter at
   REPLY before early reads or at RELAY before regular transfers.
   LOCAL sends a finite response before any REPLY and ends the exchange.
   An invalid transition or negative return aborts only this logical stream. */
#define NX_HTTP_START 1u
#define NX_HTTP_RESPONSE 2u
#define NX_HTTP_ADMITTED 3u
#define NX_HTTP_DIALED 4u
#define NX_HTTP_REPLIED 5u
#define NX_HTTP_DENIED 6u
#define NX_HTTP_REQUEST 1
#define NX_HTTP_ADMIT 2
#define NX_HTTP_DIAL 3
#define NX_HTTP_REPLY 4
#define NX_HTTP_LOCAL 5
#define NX_HTTP_RELAY 6

#define NX_HTTP_RETRY_STOP 0
#define NX_HTTP_RETRY_RETIRE 1
#define NX_HTTP_RETRY_SKIP 2
#define NX_HTTP_EXPIRED 3
typedef struct nx_http_attempt {
    size_t leases;
    uint8_t retry, reused, usable, canceled, open_timeout, expired;
} nx_http_attempt;

#define NX_HTTP_PASSTHROUGH 1
typedef struct nx_http_stream_v1 {
    uint32_t version, size;
    /* prepare returns NX_READY and immutable state or reports an option
       error. Only host services and the basic capability outlive prepare. */
    int (*prepare)(const nx_host_v1 *host, const nx_http_config *config,
                   nx_http_plan *plan, void **instance);
    void (*release)(void *instance);
    /* Input message is present for START and RESPONSE only. Output may
       borrow immutable configuration, input or the supplied scratch.
       fields and storage have plan.fields elements and plan.bytes bytes.
       Set message.headers and message.count to publish ordinary fields. */
    int (*step)(const void *instance, nx_http_session *session, uint32_t event,
                int ordered, const nx_http_message *input, nx_http_output *output);
    void (*close)(const void *instance, nx_http_session *session);
    /* Optional filter pair. A successful write consumes the nonempty input
       in full and produces at least one byte. Each read consumes a nonempty
       prefix, produces at most that many bytes and must support exact
       in-place operation. An empty final read at EOF must produce no bytes.
       Return NX_READY to continue,
       NX_HTTP_PASSTHROUGH to bypass future calls in this direction, or a
       negative error. No output may be retained beyond a synchronous call. */
    int (*encode)(const void *instance, nx_http_session *session, nx_io *io);
    int (*decode)(const void *instance, nx_http_session *session, nx_io *io, int final);
    int (*retry)(const void *instance, const nx_http_attempt *attempt);
} nx_http_stream_v1;

NX_SDK_INLINE const nx_http_stream_v1 *nx_protocol_http_stream(const nx_protocol_v4 *api) {
    return (const nx_http_stream_v1 *)nx_protocol_extension(api, NX_HTTP_STREAM_EXTENSION, NX_HTTP_STREAM_ABI);
}

NX_SDK_INLINE int nx_http_stream_valid(const nx_http_stream_v1 *api, uint32_t role) {
    return api && api->version == NX_HTTP_STREAM_ABI && api->size >= sizeof(*api) &&
           (role == NX_INBOUND || role == NX_OUTBOUND) && api->prepare && api->release &&
           api->step && (!!api->encode == !!api->decode) && (role != NX_OUTBOUND || api->retry);
}

#ifdef __cplusplus
}
#endif
#endif
