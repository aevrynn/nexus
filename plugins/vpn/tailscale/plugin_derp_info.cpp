module plugin.tailscale.derp_info;
import std;
import plugin.tailscale.services;
import plugin.tailscale.derp;
import plugin.tailscale.json;

namespace tailscale::derp {
    namespace detail {
        struct JsonServerInfo {
            std::int64_t version=0,TokenBucketBytesPerSecond=0,TokenBucketBytesBurst=0;
        };
    }
    auto parse_server_settings(std::span<std::uint8_t const> input) -> std::expected<ServerSettings,InfoError> {
        if (input.empty() || input.size()>max_info_plaintext) return std::unexpected(InfoError::size);
        auto text=std::string_view(reinterpret_cast<char const*>(input.data()),input.size());
        detail::JsonServerInfo result;
        json::Cursor cursor(text);
        std::array<JsonMember,16> fields;
        while (cursor.more()) {
            std::size_t n=0;
            if (!cursor.next(fields,{},n)) return std::unexpected(InfoError::json);
            for (std::size_t i=0;i<n;i++) {
                auto name=json::view(fields[i].key);
                auto value=json::view(fields[i].value);
                auto* dest=name=="version" ? &result.version :
                    name=="TokenBucketBytesPerSecond" ? &result.TokenBucketBytesPerSecond :
                    name=="TokenBucketBytesBurst" ? &result.TokenBucketBytesBurst : nullptr;
                if (dest && !json::read(*dest,value)) return std::unexpected(InfoError::json);
            }
        }
        if (result.version!=2) return std::unexpected(InfoError::version);
        if (result.TokenBucketBytesPerSecond<0 || result.TokenBucketBytesBurst<0) return std::unexpected(InfoError::rate);
        return ServerSettings{2,static_cast<std::uint64_t>(result.TokenBucketBytesPerSecond),static_cast<std::uint64_t>(result.TokenBucketBytesBurst)};
    }
}
