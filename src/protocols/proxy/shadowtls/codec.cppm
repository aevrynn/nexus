module;
#include "../../../../include/nexus/protocol_plugin.h"
extern "C" const nx_protocol_v3* nx_builtin_shadowtls(void);
export module shadowtls.codec;
import std;
import crypto;

export namespace shadowtls {
    inline auto filter_codec() noexcept -> nx_shadowtls_filter const* {
        static auto const* ops = []() -> nx_shadowtls_filter const* {
            auto api = nx_builtin_shadowtls();
            if (!api || api->version != NX_PROTOCOL_ABI ||
                !nx_protocol_v3_has(api, offsetof(nx_protocol_v3, filter), sizeof(api->filter)) ||
                !(api->capabilities & NX_FILTER_CODEC) || !nx_filter_valid(api->filter) ||
                std::string_view(api->filter->name) != "shadowtls") return nullptr;
            return api->filter->shadowtls;
        }();
        return ops;
    }
    enum class FilterStatus {
        payload = NX_FILTER_OK, ignored_handshake = NX_FILTER_IGNORE, alert_closed = NX_FILTER_CLOSED,
        auth_failed = NX_FILTER_AUTH, malformed = NX_FILTER_LENGTH
    };
    inline auto sign_record(void* state, std::uint8_t const* input, std::size_t size, std::uint8_t* tag) noexcept -> int {
        auto& ctx = *static_cast<crypto::HmacSha1Context*>(state);
        if (!ctx.update({input, size})) return -1;
        auto mac = ctx.snapshot();
        if (!mac || !ctx.update(std::span(*mac).first(4))) return -1;
        std::copy_n(mac->begin(), 4, tag);
        return 0;
    }
    inline auto verify_record(void* state, std::uint8_t const* input, std::size_t size,
                              std::uint8_t const* tag, int chain) noexcept -> int {
        auto& ctx = *static_cast<crypto::HmacSha1Context*>(state);
        if (!ctx.update({input, size})) return -1;
        auto mac = ctx.snapshot();
        std::span<std::uint8_t const> signature(tag, 4);
        if (!mac || !crypto::constant_time_equal(signature, std::span(*mac).first(4))) return -1;
        return (!chain || ctx.update(signature)) ? 0 : -1;
    }
}
