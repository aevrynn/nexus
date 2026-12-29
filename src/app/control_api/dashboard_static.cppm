// Read-only static directory for control-http.
export module control_api.dashboard_static;
import std;
import control_api.http_format;
import platform.os_fs;

export namespace control_api::http_detail {
    inline constexpr std::size_t kMaxDashboardFileBytes = 4 * 1024 * 1024;

    inline auto init_dashboard_root(std::string const& configured)
        -> std::expected<std::filesystem::path, std::string> {
        if (configured.empty()) return std::filesystem::path{};
        if (configured == "embedded")
            return std::unexpected("dashboard-root requires a directory (run nxc dashboard export <directory>)");
        std::error_code ec;
        auto canonical = std::filesystem::canonical(configured, ec);
        if (ec || !std::filesystem::is_directory(canonical, ec) || ec)
            return std::unexpected("control dashboard-root is not an accessible directory");
        return canonical;
    }

    inline auto dashboard_mime_type(std::filesystem::path const& file) noexcept -> std::optional<std::string_view> {
        auto ext = file.extension().string();
        for (auto& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (ext == ".html") return "text/html; charset=utf-8";
        if (ext == ".js" || ext == ".mjs") return "text/javascript; charset=utf-8";
        if (ext == ".css") return "text/css; charset=utf-8";
        if (ext == ".svg") return "image/svg+xml";
        if (ext == ".png") return "image/png";
        if (ext == ".ico") return "image/x-icon";
        if (ext == ".json" || ext == ".webmanifest") return "application/json; charset=utf-8";
        if (ext == ".woff2") return "font/woff2";
        if (ext == ".txt") return "text/plain; charset=utf-8";
        return std::nullopt;
    }

    inline auto decode_dashboard_path(std::string_view raw) -> std::optional<std::string> {
        if (raw.empty() || raw.front() != '/' || raw.size() > 512) return std::nullopt;
        if (raw.contains("..") || raw.contains('\\')) return std::nullopt;
        auto hex = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        std::string decoded;
        decoded.reserve(raw.size());
        for (std::size_t i = 0; i < raw.size(); ++i) {
            unsigned char ch = static_cast<unsigned char>(raw[i]);
            if (ch == '%') {
                if (i + 2 >= raw.size()) return std::nullopt;
                int hi = hex(raw[i + 1]), lo = hex(raw[i + 2]);
                if (hi < 0 || lo < 0) return std::nullopt;
                ch = static_cast<unsigned char>((hi << 4) | lo);
                if (ch == '/' || ch == '\\' || ch == '\0' || ch == '.') return std::nullopt;
                i += 2;
            }
            if (ch < 0x20 || ch == 0x7f || ch == '\\') return std::nullopt;
            decoded.push_back(static_cast<char>(ch));
        }
        std::size_t pos = 1;
        while (pos < decoded.size()) {
            auto slash = decoded.find('/', pos);
            auto seg = slash == std::string::npos
                ? std::string_view(decoded).substr(pos)
                : std::string_view(decoded).substr(pos, slash - pos);
            if (seg == "." || seg == ".." || (!seg.empty() && seg.front() == '.')) return std::nullopt;
            if (slash == std::string::npos) break;
            pos = slash + 1;
        }
        return decoded;
    }

    inline auto build_dashboard_http_response(std::string_view mime, std::string_view body,
        std::size_t content_length, bool immutable) -> std::string {
        auto cache = immutable ? "public, max-age=31536000, immutable" : "no-cache";
        return std::format(
            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: {}\r\n"
            "X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\n"
            "Content-Security-Policy: default-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; script-src 'self'; object-src 'none'; frame-ancestors 'none'\r\n"
            "Connection: close\r\n\r\n{}",
            mime, content_length, cache, body);
    }

    inline auto dashboard_method_not_allowed() -> std::string {
        constexpr std::string_view body =
            "{\"error\":{\"code\":\"method-not-allowed\",\"message\":\"dashboard is read-only\"}}\n";
        return std::format(
            "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Type: application/json\r\n"
            "Content-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{}",
            body.size(), body);
    }

    inline auto serve_dashboard_request(std::filesystem::path const& root, std::string_view method,
        std::string_view raw_path) -> std::string {
        if (method != "GET" && method != "HEAD") return dashboard_method_not_allowed();
        auto decoded = decode_dashboard_path(raw_path);
        if (!decoded) return json_error(400, "Bad Request", "invalid-path", "invalid dashboard path");
        std::string_view rel(*decoded);
        while (!rel.empty() && rel.front() == '/') rel.remove_prefix(1);
        std::string target = rel.empty() ? std::string("index.html") : std::string(rel);
        bool const head_only = (method == "HEAD");
        auto check_target = [&](std::string_view p) -> std::optional<std::string_view> {
            std::filesystem::path fp(p);
            auto fname = fp.filename().string();
            if (fname.empty() || fname.front() == '.') return std::nullopt;
            return dashboard_mime_type(fp);
        };
        bool const has_ext = !rel.empty() && std::filesystem::path(rel).has_extension();
        auto mime = check_target(target);
        if (!mime) {
            if (has_ext || std::filesystem::path(target).filename().string().starts_with('.'))
                return json_error(403, "Forbidden", "unsupported-media", "disallowed static file extension");
            target = "index.html";
            mime = check_target(target);
            if (!mime) return json_error(403, "Forbidden", "unsupported-media", "disallowed static file extension");
        }
        auto read = platform::read_confined_regular_file(root, target, kMaxDashboardFileBytes, head_only);
        using S = platform::ConfinedFileRead::Status;
        if (read.status == S::forbidden)
            return json_error(403, "Forbidden", "path-outside-root", "access outside dashboard-root is denied");
        if (read.status == S::not_found || read.status == S::is_directory)
            return json_error(404, "Not Found", "not-found", "dashboard asset not found");
        if (read.status == S::too_large)
            return json_error(413, "Payload Too Large", "asset-too-large", "dashboard file exceeds 4 MiB");
        if (read.status != S::ok)
            return json_error(500, "Internal Server Error", "read-failed", "failed reading dashboard asset");
        return build_dashboard_http_response(*mime, read.body, static_cast<std::size_t>(read.size), target.starts_with("assets/"));
    }
}
