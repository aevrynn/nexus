module desktop.workspace_sync:webdav;
import std;
import desktop.loopback_ipv6;

namespace desktop { struct WebDavResponse; }

namespace desktop::webdav_detail {
    constexpr std::size_t kMaxDavResponseBytes = 16u * 1024u * 1024u;
    constexpr auto kDavTimeout = std::chrono::seconds(15);

    struct ParsedDavUrl {
        bool is_https = false;
        std::string host;
        std::uint16_t port = 443;
        std::string path;
    };

    auto lower_ascii(std::string_view s) -> std::string {
        std::string out(s);
        for (char& c : out) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
        return out;
    }

    auto trim(std::string_view s) noexcept -> std::string_view {
        while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
        while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
        return s;
    }

    auto has_ctl(std::string_view s) noexcept -> bool {
        for (unsigned char c : s) if (c < 0x20u || c == 0x7Fu) return true;
        return false;
    }

    auto is_loopback_host(std::string_view host) noexcept -> bool {
        if (host == "127.0.0.1" || net_detail::is_ipv6_loopback_addr(host)) return true;
        if (host.size() == 9) {
            constexpr std::string_view lh = "localhost";
            for (std::size_t i = 0; i < 9; ++i) {
                char c = host[i];
                if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
                if (c != lh[i]) return false;
            }
            return true;
        }
        return false;
    }

    auto parse_dav_url(std::string_view raw) -> std::expected<ParsedDavUrl, std::string> {
        auto sv = trim(raw);
        if (sv.empty() || sv.size() > 2048) return std::unexpected("WebDAV URL empty or too long");
        for (unsigned char c : sv) {
            if (c <= 0x20u || c == 0x7Fu || c == '"' || c == '\'' || c == '\\') {
                return std::unexpected("WebDAV URL contains forbidden whitespace or quote characters");
            }
        }
        ParsedDavUrl out{};
        std::string_view rest;
        if (sv.size() >= 8 && lower_ascii(sv.substr(0, 8)) == "https://") {
            out.is_https = true; out.port = 443; rest = sv.substr(8);
        } else if (sv.size() >= 7 && lower_ascii(sv.substr(0, 7)) == "http://") {
            out.is_https = false; out.port = 80; rest = sv.substr(7);
        } else {
            return std::unexpected("WebDAV URL must use https:// (http:// only allowed on loopback)");
        }
        auto delim = rest.find_first_of("/?#");
        auto authority = (delim == std::string_view::npos) ? rest : rest.substr(0, delim);
        auto tail = (delim == std::string_view::npos) ? std::string_view{} : rest.substr(delim);
        if (auto h = tail.find('#'); h != std::string_view::npos) tail = tail.substr(0, h);
        out.path = tail.empty() ? std::string("/") : (tail.front() == '/' ? std::string(tail) : ("/" + std::string(tail)));
        if (authority.empty() || authority.contains('@')) {
            return std::unexpected("WebDAV URL must not embed credentials in authority");
        }
        if (authority.front() == '[') {
            auto close = authority.find(']');
            if (close == std::string_view::npos || close <= 1) return std::unexpected("invalid IPv6 WebDAV host");
            out.host = std::string(authority.substr(1, close - 1));
            auto tail = authority.substr(close + 1);
            if (!tail.empty()) {
                if (tail.front() != ':' || tail.size() == 1) return std::unexpected("invalid WebDAV port");
                unsigned p = 0;
                auto ps = tail.substr(1);
                auto [e, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), p);
                if (ec != std::errc{} || e != ps.data() + ps.size() || p < 1 || p > 65535) return std::unexpected("WebDAV port out of range");
                out.port = static_cast<std::uint16_t>(p);
            }
        } else {
            auto colon = authority.rfind(':');
            if (colon != std::string_view::npos) {
                out.host = std::string(authority.substr(0, colon));
                auto ps = authority.substr(colon + 1);
                unsigned p = 0;
                auto [e, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), p);
                if (ec != std::errc{} || e != ps.data() + ps.size() || p < 1 || p > 65535) return std::unexpected("WebDAV port out of range");
                out.port = static_cast<std::uint16_t>(p);
            } else {
                out.host = std::string(authority);
            }
        }
        if (out.host.empty()) return std::unexpected("WebDAV host required");
        if (!out.is_https && !is_loopback_host(out.host)) {
            return std::unexpected("Plaintext http:// WebDAV is forbidden for non-loopback hosts; use https://");
        }
        return out;
    }

    auto base64_encode(std::string_view input) -> std::string {
        static constexpr char kTab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        out.reserve(((input.size() + 2) / 3) * 4);
        std::size_t i = 0;
        while (i + 3 <= input.size()) {
            std::uint32_t v = (static_cast<std::uint32_t>(static_cast<unsigned char>(input[i])) << 16) |
                              (static_cast<std::uint32_t>(static_cast<unsigned char>(input[i + 1])) << 8) |
                              static_cast<std::uint32_t>(static_cast<unsigned char>(input[i + 2]));
            out.push_back(kTab[(v >> 18) & 0x3Fu]); out.push_back(kTab[(v >> 12) & 0x3Fu]);
            out.push_back(kTab[(v >> 6) & 0x3Fu]);  out.push_back(kTab[v & 0x3Fu]);
            i += 3;
        }
        if (i < input.size()) {
            std::uint32_t v = static_cast<std::uint32_t>(static_cast<unsigned char>(input[i])) << 16;
            if (i + 1 < input.size()) v |= static_cast<std::uint32_t>(static_cast<unsigned char>(input[i + 1])) << 8;
            out.push_back(kTab[(v >> 18) & 0x3Fu]); out.push_back(kTab[(v >> 12) & 0x3Fu]);
            out.push_back(i + 1 < input.size() ? kTab[(v >> 6) & 0x3Fu] : '=');
            out.push_back('=');
        }
        return out;
    }

    auto parse_http_headers(std::string_view raw_headers, int& out_status, std::string& out_etag) -> bool {
        out_status = 0;
        out_etag.clear();
        bool parsed_status = false;
        std::size_t pos = 0;
        while (pos < raw_headers.size()) {
            auto nl = raw_headers.find('\n', pos);
            auto line = (nl == std::string_view::npos) ? raw_headers.substr(pos) : raw_headers.substr(pos, nl - pos);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            pos = (nl == std::string_view::npos) ? raw_headers.size() : nl + 1;
            if (line.starts_with("HTTP/")) {
                auto sp = line.find(' ');
                if (sp != std::string_view::npos) {
                    auto code_sv = trim(line.substr(sp + 1));
                    int code = 0;
                    auto [ptr, ec] = std::from_chars(code_sv.data(), code_sv.data() + std::min<std::size_t>(3, code_sv.size()), code);
                    if (ec == std::errc{}) { out_status = code; out_etag.clear(); parsed_status = true; }
                }
                continue;
            }
            auto colon = line.find(':');
            if (colon == std::string_view::npos) continue;
            if (lower_ascii(trim(line.substr(0, colon))) == "etag") out_etag = std::string(trim(line.substr(colon + 1)));
        }
        return parsed_status;
    }

    auto execute_http(
        ParsedDavUrl const& u,
        std::string_view method,
        std::string_view full_url,
        std::string_view username,
        std::string_view password,
        std::span<std::pair<std::string, std::string> const> extra_headers,
        std::string_view body) -> WebDavResponse;
}
