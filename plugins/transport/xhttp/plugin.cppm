module;
#include <nexus/protocol_http_channel.h>
export module plugin.xhttp;
import plugin.xhttp.http;

namespace {
    constexpr nx_extension extensions[]{
        {NX_HTTP_CHANNEL_EXTENSION, &nexus::xhttp::channel::api},
    };
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI,
        .size = sizeof(nx_protocol_v4),
        .capabilities = NX_TRANSPORT,
        .extensions = extensions,
        .extension_count = 1,
        .name = "xhttp",
    };
}

NX_PLUGIN_ENTRY(xhttp) {
    return &descriptor;
}
