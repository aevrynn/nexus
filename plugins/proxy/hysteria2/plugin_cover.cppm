module;
#include <nexus/protocol_quic_profile.h>
export module plugin.hysteria2.cover;
import std;
import plugin.hysteria2.wire;

export namespace hy2_plugin {
    [[nodiscard]] inline auto lower(char c) noexcept -> char {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    }
    [[nodiscard]] inline auto token(Text name) noexcept -> bool {
        return !name.empty() && std::ranges::all_of(name, [](char c) {
            c = lower(c);
            return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || Text("!#$%&'*+-.^_`|~").contains(c);
        });
    }
    [[nodiscard]] inline auto valid_value(Text value) noexcept -> bool {
        return std::ranges::all_of(value, [](unsigned char c) { return c == 9 || (c >= 32 && c != 127); });
    }
    [[nodiscard]] inline auto visible(Text text) noexcept -> bool {
        return std::ranges::all_of(text, [](unsigned char ch) { return ch > 32 && ch < 127; });
    }
    template<class Integer>
    [[nodiscard]] auto decimal(Text value) noexcept -> std::optional<Integer> {
        if (value.empty()) return {};
        Integer output;
        auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), output);
        if (ec != std::errc{} || end != value.data() + value.size()) return {};
        return output;
    }

    using Headers = std::vector<std::pair<std::string, std::string>>;
    [[nodiscard]] inline auto allowed(Text name, Text value, std::size_t limit = 64) -> bool {
        if (name.size() > limit || value.size() > 4096 || !token(name) || !valid_value(value)) return false;
        static constexpr Text blocked[]{"connection", "keep-alive", "proxy-connection", "transfer-encoding",
            "upgrade", "te", "host", "content-length", "proxy-authenticate"};
        return !name.starts_with("hysteria-") && !std::ranges::contains(blocked, name);
    }

    struct Origin {
        std::string host, base, authority;
        std::uint16_t port{};
        bool secure{};
        [[nodiscard]] auto parse(this Origin& self, Text url) -> bool {
            if (url.size() > 2048 || !visible(url)) return false;
            self.secure = url.starts_with("https://");
            if (!self.secure && !url.starts_with("http://")) return false;
            url.remove_prefix(self.secure ? 8 : 7);
            auto slash = url.find('/');
            auto auth = url.substr(0, slash);
            if (auth.empty() || auth.contains('@')) return false;
            if (slash != url.npos) {
                self.base = url.substr(slash);
                while (self.base.ends_with('/')) self.base.pop_back();
            }
            auto host = auth;
            auto split = auth.rfind(':');
            if (auth.front() == '[') {
                auto end = auth.find(']');
                if (end == auth.npos || (end + 1 != auth.size() && auth[end + 1] != ':')) return false;
                host = auth.substr(1, end - 1);
                split = end + 1 == auth.size() ? auth.npos : end + 1;
            } else if (split != auth.npos) host = auth.substr(0, split);
            if (host.empty() || host.size() > 253) return false;
            self.host = host;
            self.authority = auth;
            self.port = split == auth.npos ? (self.secure ? 443 : 80) :
                decimal<std::uint16_t>(auth.substr(split + 1)).value_or(0);
            return self.port != 0;
        }
    };

    [[nodiscard]] inline auto relative_path(Text path) -> std::optional<std::string> {
        path = path.substr(0, path.find_first_of("?#"));
        if (!path.starts_with('/') || path.size() > 2048) return {};
        std::string result, segment;
        for (std::size_t i = 1; i <= path.size(); ++i) {
            unsigned char c = i == path.size() ? '/' : path[i];
            if (c == '%') {
                if (i + 2 >= path.size()) return {};
                auto [end, ec] = std::from_chars(path.data() + i + 1, path.data() + i + 3, c, 16);
                if (ec != std::errc{} || end != path.data() + i + 3) return {};
                i += 2;
            }
            if (c < 32 || c == 127 || c == '\\') return {};
            if (c != '/') { segment.push_back(static_cast<char>(c)); continue; }
            if (segment == "." || segment == "..") return {};
            if (!segment.empty()) {
                if (!result.empty()) result += '/';
                result += segment;
                segment.clear();
            }
        }
        return result;
    }

    [[nodiscard]] inline auto mime(Text extension) -> Text {
        static constexpr std::pair<Text, Text> types[]{
            {".html", "text/html; charset=utf-8"}, {".htm", "text/html; charset=utf-8"},
            {".css", "text/css; charset=utf-8"}, {".js", "application/javascript; charset=utf-8"},
            {".mjs", "application/javascript; charset=utf-8"}, {".json", "application/json"},
            {".xml", "application/xml"}, {".txt", "text/plain; charset=utf-8"},
            {".svg", "image/svg+xml"}, {".png", "image/png"}, {".jpg", "image/jpeg"},
            {".jpeg", "image/jpeg"}, {".gif", "image/gif"}, {".ico", "image/x-icon"},
            {".webp", "image/webp"}, {".woff2", "font/woff2"}, {".pdf", "application/pdf"}
        };
        for (auto [ext, type] : types)
            if (std::ranges::equal(ext, extension, {}, std::identity{}, lower)) return type;
        return "application/octet-stream";
    }

    struct Cover {
        enum class Kind { none, file, proxy, content };
        Kind kind{};
        Origin origin;
        std::string content, root;
        std::uint16_t status = 200;
        Headers headers;
        bool rewrite = true;
    };

    struct Response {
        bool head = false;
        static auto submit(nx_quic_port_v1 const& port, std::int64_t id, unsigned status, bool omit,
                           Headers const& fields = {}, nx_quic_bytes body = {}) -> int {
            if (status == 204 || status == 304) body = {};
            std::array<nx_h3_field, 66> out;
            auto code = std::to_string(status);
            auto length = std::to_string(body.size);
            std::size_t count = 0;
            out[count++] = field(":status", code);
            if (status != 204) out[count++] = field("content-length", length);
            for (auto const& [name, value] : fields) {
                if (count == out.size()) break;
                out[count++] = field(name, value);
            }
            auto send = !omit && body.size;
            if (port.headers(port.context, id, out.data(), count, send ? 0 : NX_QUIC_END)) return NX_QUIC_ERROR;
            if (!send) return NX_QUIC_OK;
            std::size_t written{};
            return port.write(port.context, id, body, NX_QUIC_END, &written);
        }

        [[nodiscard]] auto start(this Response& self, Cover const& cover, nx_quic_port_v1 const& port,
                                 std::int64_t id, std::span<nx_h3_field const> fields) -> int {
            Text method = "GET", path = "/", authority;
            for (auto const& h : fields) {
                Text key{h.name, h.name_size}, value{h.value, h.value_size};
                if (key == ":method") method = value;
                else if (key == ":path") path = value;
                else if (key == ":authority") authority = value;
            }
            self.head = method == "HEAD";
            if (cover.kind == Cover::Kind::content)
                return submit(port, id, cover.status, self.head, cover.headers, view(Text(cover.content)));
            if (cover.kind == Cover::Kind::file) {
                if (!self.head && method != "GET") return submit(port, id, 405, true, {{"allow", "GET, HEAD"}});
                auto relative = relative_path(path);
                if (!relative) return submit(port, id, 404, true);
                nx_quic_document doc{.path = view(Text(*relative)), .head = self.head};
                return port.forward->fetch(port.context, id, &doc);
            }
            if (cover.kind != Cover::Kind::proxy) return submit(port, id, 404, true);
            auto const& origin = cover.origin;
            if (!path.starts_with('/') || !visible(path)) path = "/";
            if (method.size() > 64 || !token(method)) method = "GET";
            if (cover.rewrite || authority.empty() || authority.size() > 4096 || !valid_value(authority))
                authority = origin.authority;
            constexpr Text host = " HTTP/1.1\r\nHost: ";
            constexpr Text end = "Accept-Encoding: identity\r\nConnection: close\r\n\r\n";
            std::string request;
            request.reserve(method.size() + 1 + origin.base.size() + path.size() + host.size() +
                            authority.size() + 2 + end.size());
            request.append(method).append(" ").append(origin.base).append(path)
                .append(host).append(authority).append("\r\n");
            for (auto const& h : fields) {
                Text key{h.name, h.name_size}, value{h.value, h.value_size};
                if (!allowed(key, value) || key == "accept-encoding") continue;
                request.append(key).append(": ").append(value).append("\r\n");
            }
            request.append(end);
            nx_quic_document doc{.origin = view(Text(origin.host)), .request = view(Text(request)),
                                 .port = origin.port, .secure = origin.secure, .head = self.head};
            return port.forward->fetch(port.context, id, &doc);
        }

        [[nodiscard]] auto finish(this Response const& self, Cover const& cover, nx_quic_port_v1 const& port,
                                  std::int64_t id, unsigned status, Text metadata, nx_quic_bytes body) -> int {
            Headers result;
            if (cover.kind == Cover::Kind::file && status == 200) result.emplace_back("content-type", mime(metadata));
            if (cover.kind == Cover::Kind::proxy && !metadata.empty()) {
                auto trim = [](Text value) {
                    auto start = value.find_first_not_of(" \t");
                    if (start == value.npos) return Text{};
                    return value.substr(start, value.find_last_not_of(" \t") + 1 - start);
                };
                for (auto line : metadata | std::views::split(Text("\r\n"))) {
                    Text row(line);
                    auto split = row.find(':');
                    if (split == row.npos) continue;
                    std::string name(trim(row.substr(0, split)));
                    std::ranges::transform(name, name.begin(), lower);
                    auto value = trim(row.substr(split + 1));
                    if (allowed(name, value)) result.emplace_back(std::move(name), value);
                    if (result.size() == 64) break;
                }
            }
            return submit(port, id, status, self.head, result, body);
        }
    };
}
