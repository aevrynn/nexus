export module control_api.dashboard_static;
import std;
import control_api.http_format;

export namespace control_api::http_detail {
    inline auto init_dashboard_root(std::string const& configured)
        -> std::expected<std::filesystem::path, std::string> {
        if (configured.empty()) return std::filesystem::path{};
        return std::unexpected("control web dashboard is unavailable in this build");
    }

    inline auto serve_dashboard_request(std::filesystem::path const&, std::string_view,
        std::string_view) -> std::string {
        return json_error(404, "Not Found", "not-found", "web dashboard is disabled in this build");
    }
}
