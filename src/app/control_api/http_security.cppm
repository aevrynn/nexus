export module control_api.http_security;

import std;
import control_api.http_extra_routes;
import control_api.http_format;
import control_api.http_stream;
import crypto;
import platform.ip_address;

export namespace control_api::http_detail {
    [[nodiscard]] inline auto ascii_iequal(std::string_view a, std::string_view b) noexcept -> bool {
        if (a.size() != b.size()) return false;
        for (std::size_t i = 0; i < a.size(); ++i) {
            auto ca = static_cast<unsigned char>(a[i]);
            auto cb = static_cast<unsigned char>(b[i]);
            if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca + ('a' - 'A'));
            if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb + ('a' - 'A'));
            if (ca != cb) return false;
        }
        return true;
    }

    [[nodiscard]] inline auto is_loopback_host(std::string_view host) noexcept -> bool {
        if (ascii_iequal(host, "localhost")) return true;
        auto ip = platform::parse_ip_address(host);
        if (!ip) return false;
        if (ip->size == 4) return ip->bytes[0] == 127;
        for (std::size_t i = 0; i < 15; ++i) if (ip->bytes[i] != 0) return false;
        return ip->bytes[15] == 1;
    }

    [[nodiscard]] inline auto is_unspecified_host(std::string_view host) noexcept -> bool {
        auto ip = platform::parse_ip_address(host);
        if (!ip) return false;
        for (std::size_t i = 0; i < ip->size; ++i) if (ip->bytes[i] != 0) return false;
        return true;
    }

    [[nodiscard]] inline auto parse_host_authority(std::string_view raw) noexcept
        -> std::optional<std::pair<std::string_view, std::string_view>> {
        if (raw.empty() || raw.size() > 300) return std::nullopt;
        for (unsigned char c : raw)
            if (c <= 0x20 || c >= 0x7f || c == '/' || c == '@' || c == '\\' || c == '?' || c == '#')
                return std::nullopt;
        std::string_view host;
        std::string_view port;
        if (raw.front() == '[') {
            auto close = raw.find(']');
            if (close == std::string_view::npos || close <= 1) return std::nullopt;
            host = raw.substr(1, close - 1);
            auto rest = raw.substr(close + 1);
            if (!rest.empty()) {
                if (rest.front() != ':' || rest.size() == 1) return std::nullopt;
                port = rest.substr(1);
            }
        } else {
            auto colon = raw.find(':');
            if (colon == std::string_view::npos) {
                host = raw;
            } else {
                if (raw.find(':', colon + 1) != std::string_view::npos) return std::nullopt;
                host = raw.substr(0, colon);
                port = raw.substr(colon + 1);
                if (port.empty()) return std::nullopt;
            }
        }
        if (host.empty()) return std::nullopt;
        if (!port.empty()) {
            std::uint32_t p = 0;
            auto [end, ec] = std::from_chars(port.data(), port.data() + port.size(), p);
            if (ec != std::errc{} || end != port.data() + port.size() || p == 0 || p > 65535)
                return std::nullopt;
        }
        return std::pair{host, port};
    }

    [[nodiscard]] inline auto is_allowed_host_header(std::string_view host_hdr,
        std::string_view listen_host) noexcept -> bool {
        if (listen_host.empty()) return true;
        auto parsed = parse_host_authority(host_hdr);
        if (!parsed) return false;
        auto const [host, _] = *parsed;
        if (ascii_iequal(host, listen_host)) return true;
        if (is_loopback_host(listen_host)) return is_loopback_host(host);
        if (is_unspecified_host(listen_host)) return is_loopback_host(host) || platform::parse_ip_address(host).has_value();
        return false;
    }

    [[nodiscard]] inline auto is_same_origin(std::string_view origin, std::string_view host_hdr) noexcept -> bool {
        if (origin.empty() || host_hdr.empty()) return false;
        std::string_view rest;
        if (origin.starts_with("http://")) rest = origin.substr(7);
        else if (origin.starts_with("https://")) rest = origin.substr(8);
        else return false;
        if (rest.contains('/') || rest.contains('?') || rest.contains('#')) return false;
        return ascii_iequal(rest, host_hdr);
    }

    [[nodiscard]] inline auto is_mutation_method(std::string_view method) noexcept -> bool {
        return method != "GET" && method != "HEAD" && method != "OPTIONS";
    }

    [[nodiscard]] inline auto is_json_content_type(std::string_view ct) noexcept -> bool {
        auto semi = ct.find(';');
        auto media = semi == std::string_view::npos ? ct : ct.substr(0, semi);
        while (!media.empty() && (media.back() == ' ' || media.back() == '\t')) media.remove_suffix(1);
        while (!media.empty() && (media.front() == ' ' || media.front() == '\t')) media.remove_prefix(1);
        return ascii_iequal(media, "application/json");
    }

    // A successful check returns the CORS response origin, or an empty view
    // for requests that do not need CORS response headers.
    [[nodiscard]] inline auto check_api_browser_guards(
        ParsedHttpRequest const& req, std::string_view listen_host,
        std::span<std::string const> cors_allow_origins) -> std::expected<std::string_view, std::string> {
        if (!req.valid)
            return std::unexpected(json_error(400, "Bad Request", "invalid-request", "invalid request line"));
        auto host_hdr = extract_header_value(req.headers, "host");
        if (!is_allowed_host_header(host_hdr, listen_host)) {
            if (host_hdr.empty())
                return std::unexpected(json_error(400, "Bad Request", "invalid-host", "missing Host header"));
            return std::unexpected(json_error(403, "Forbidden", "host-not-allowed", "Host header is not an allowed listen authority"));
        }
        auto req_origin = extract_header_value(req.headers, "origin");
        auto matched_cors = match_cors_origin(cors_allow_origins, req_origin);
        bool const started = !listen_host.empty();
        bool const mut = is_mutation_method(req.method);
        if (!req_origin.empty() && req.method != "OPTIONS") {
            bool const allowed = matched_cors.has_value() || is_same_origin(req_origin, host_hdr);
            if (!allowed && (mut || started || !cors_allow_origins.empty()))
                return std::unexpected(json_error(403, "Forbidden", "cors-origin-denied", "origin is not allowed"));
        }
        if (mut) {
            auto ct = extract_header_value(req.headers, "content-type");
            if (ct.empty() ? started && !req.body.empty() : !is_json_content_type(ct)) {
                return std::unexpected(json_error(415, "Unsupported Media Type", "invalid-content-type",
                    "JSON mutations require Content-Type: application/json"));
            }
        }
        return matched_cors.value_or(std::string_view{});
    }

    inline auto cleanse_string(std::string& s) noexcept -> void {
        if (!s.empty()) {
            crypto::cleanse({reinterpret_cast<std::uint8_t*>(s.data()), s.size()});
            s.clear();
        }
    }
}
