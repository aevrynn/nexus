#pragma once

namespace panel_fixture {
    inline auto services(std::string cache = {}) -> config::ServicesConfig {
        config::ServicesConfig config;
        config.listener_users.emplace().cache_path = std::move(cache);
        config.plugins.push_back({.name = "accounts", .spec = {.library = "builtin:ssmapi"},
                                  .control_http = {"/server/v1", "/ssmapi"}, .users = true});
        return config;
    }

    inline auto request(control_api::HttpControlServer& server, std::string_view method, std::string_view path,
                        std::string_view body = {}, std::string_view headers = {}) -> std::string {
        auto raw = std::format("{} {} HTTP/1.1\r\nHost: localhost\r\n{}Content-Type: application/json\r\n"
                               "Content-Length: {}\r\n\r\n{}", method, path, headers, body.size(), body);
        return server.handle_direct_http_for_test(raw, [] { return control_api::ControlSnapshot{}; },
            [](std::span<std::string_view const>) -> std::expected<std::string, std::string> {
                return std::unexpected("no host commands");
            });
    }

    inline constexpr std::string_view alice = R"({"username":"alice","uPSK":"AQEBAQEBAQEBAQEBAQEBAQ==","byteQuota":1000})";
    inline constexpr std::string_view rotate = R"({"uPSK":"AgICAgICAgICAgICAgICAg=="})";
}
