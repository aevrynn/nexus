module;
#include "../../../../include/nexus/protocol_plugin.h"
#ifndef NEXUS_PROTOCOL_MODULES
extern "C" const nx_protocol_v3* nx_builtin_shadowsocks(void);
#endif
export module shadowsocks.codec;
import std;
#ifdef NEXUS_PROTOCOL_MODULES
import relay.module_loader;
#endif

export namespace shadowsocks {
    using SessionFields = nx_session_fields;
    inline constexpr int bad_type=NX_SESSION_TYPE, bad_time=NX_SESSION_TIME,
        bad_binding=NX_SESSION_BINDING, bad_address=NX_SESSION_ADDRESS,
        bad_padding=NX_SESSION_PADDING, collision=NX_SESSION_COLLISION;

    inline auto session_codec() -> std::expected<nx_session_v1 const*,std::string> const& {
        static auto const table=[]() -> std::expected<nx_session_v1 const*,std::string> {
#ifdef NEXUS_PROTOCOL_MODULES
            auto entry=relay::module_entry<decltype(nexus_protocol)>("shadowsocks","nexus_protocol");
            if (!entry) return std::unexpected(entry.error());
            auto api=(*entry)();
#else
            auto api=nx_builtin_shadowsocks();
#endif
            constexpr auto flags=NX_SESSION_CODEC|NX_INBOUND|NX_OUTBOUND|NX_DATAGRAMS|NX_SOCKS_ADDRESS;
            if (!api || api->version!=NX_PROTOCOL_ABI ||
                !nx_protocol_v3_has(api,offsetof(nx_protocol_v3,session_codec),sizeof(api->session_codec)) ||
                (api->capabilities&flags)!=flags || !nx_session_valid(api->session_codec) ||
                std::string_view(api->session_codec->name)!="shadowsocks-2022")
                return std::unexpected("invalid Shadowsocks session ABI");
            return api->session_codec;
        }();
        return table;
    }
}
