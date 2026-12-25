export module desktop.control_config;

import std;

export namespace desktop_ui_helpers {
    auto read_file_text(std::filesystem::path const& path) -> std::string;

    struct ControlConfigParsed {
        std::string http_host = "127.0.0.1";
        std::uint16_t http_port = 19090;
        std::string bearer_token;
    };

    auto parse_http_listen_spec(std::string_view listen, ControlConfigParsed& out) -> void;
    auto read_trimmed_token(std::filesystem::path const& tok_path) -> std::string;
    auto parse_control_config(std::string_view cfg_text, std::filesystem::path const& base_dir = {}) -> ControlConfigParsed;
}
