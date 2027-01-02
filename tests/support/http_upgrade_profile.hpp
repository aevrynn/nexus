#pragma once
#include "../../include/nexus/protocol_http_upgrade.h"

namespace upgrade_test {
    struct Field { std::string_view name, value; };

    inline auto profile(bool client, std::string_view authority = {}, std::string_view path = "/",
        std::span<Field const> fields = {}) -> std::expected<httpupgrade::Profile, httpupgrade::Status> {
        auto module = relay::plugin_descriptor("module:httpupgrade", {}, NX_TRANSPORT);
        if (!module) return std::unexpected(httpupgrade::Status::upgrade);
        std::vector<nx_http_field> headers;
        for (auto [name, value] : fields) headers.push_back({{name.data(), name.size()}, {value.data(), value.size()}});
        return httpupgrade::Profile::bind(nx_protocol_http_upgrade(*module),
            {{authority.data(), authority.size()}, {path.data(), path.size()}, headers.data(), headers.size(),
             static_cast<std::uint8_t>(client)});
    }
}
