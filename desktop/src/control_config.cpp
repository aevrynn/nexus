module desktop.control_config;

import std;
import config;
import rulefile;
import desktop.http_control;
import desktop.mini_json;
import desktop.os;

namespace desktop_ui_helpers {
    auto read_file_text(std::filesystem::path const& path) -> std::string {
        std::ifstream in(path, std::ios::binary);
        if (!in) return {};
        std::ostringstream ss;
        ss << in.rdbuf();
        return std::move(ss).str();
    }

    namespace {
        auto load_bearer(std::string_view path) -> std::string {
            auto secret = rulefile::read_private_file(path);
            if (!secret) return {};
            auto bytes = secret->bytes();
            std::string_view token(bytes.data(), bytes.size());
            while (!token.empty() && (token.back() == '\n' || token.back() == '\r')) token.remove_suffix(1);
            if (token.size() < 16 || token.size() > 512) return {};
            return std::string(token);
        }
    }

    auto parse_launch_config(std::string_view text) -> std::expected<ControlConfigParsed, std::string> {
        auto settings = config::parse_launch_settings(text);
        if (!settings) return std::unexpected("Invalid KDL or control configuration");
        ControlConfigParsed result{};
        result.tun_inbound = settings->tun_inbound;
        if (!settings->control_http) return result;
        auto& spec = *settings->control_http;
        if (spec.host == "0.0.0.0") spec.host = "127.0.0.1";
        if (spec.host == "::") spec.host = "::1";
        // The shared configuration parser already requires a numeric address.
        if (spec.host != "::1" && !spec.host.starts_with("127."))
            return std::unexpected("Service control must be available on loopback");
        result.http_host = std::move(spec.host);
        result.http_port = spec.port;
        if (!spec.bearer_token_file.empty()) {
            result.bearer_token = load_bearer(spec.bearer_token_file);
            if (result.bearer_token.empty()) return std::unexpected("Cannot read a valid control token");
        }
        return result;
    }

    auto parse_control_config(std::string_view cfg_text) -> ControlConfigParsed {
        return parse_launch_config(cfg_text).value_or(ControlConfigParsed{});
    }

    auto attach_local_service(std::filesystem::path const& path, desktop::HttpControlClient& destination)
        -> std::expected<void, std::string> {
        if (!path.is_absolute()) return std::unexpected("Service configuration path must be absolute");
        auto text = rulefile::read_regular_file(desktop::os::path_to_utf8(path));
        if (!text) return std::unexpected("Cannot read local service configuration");
        auto cfg = parse_launch_config(*text);
        if (!cfg) return std::unexpected(std::move(cfg.error()));
        if (!cfg->http_port) return std::unexpected("No HTTP control listener in service configuration");
        desktop::HttpControlClient probe(cfg->http_host, cfg->http_port, cfg->bearer_token);
        auto reply = probe.status();
        if (reply.status_code == 401 || reply.status_code == 403)
            return std::unexpected("Service denied access to the control interface");
        if (!reply.ok) return std::unexpected("Local service unavailable");
        auto status = desktop::json_parse(reply.body);
        if (!status || !status->is_object()) return std::unexpected("Invalid service status");
        auto const& obj = std::get<desktop::JsonObject>(status->data);
        if (desktop::json_get_string(obj, "instance").empty() ||
            desktop::json_get_string(obj, "state") != "running" || !desktop::json_find(obj, "control_generation"))
            return std::unexpected("Expected a running Nexus service");
        std::move(*cfg).apply(destination);
        return {};
    }
}
