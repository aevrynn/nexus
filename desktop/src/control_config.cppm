export module desktop.control_config;

import std;
import desktop.http_control;

export namespace desktop_ui_helpers {
    auto read_file_text(std::filesystem::path const& path) -> std::string;

    struct ControlConfigParsed {
        std::string http_host;
        std::uint16_t http_port = 0;
        std::string bearer_token;
    };

    auto parse_control_config(std::string_view cfg_text) -> ControlConfigParsed;
    [[nodiscard]] auto attach_local_service(std::filesystem::path const& path, desktop::HttpControlClient& destination)
        -> std::expected<void, std::string>;
}
