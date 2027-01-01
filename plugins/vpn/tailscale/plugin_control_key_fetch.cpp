module plugin.tailscale.control_key_fetch;
import std;
import plugin.tailscale.services;
import plugin.tailscale.json;
import plugin.tailscale.control;

namespace tailscale::control_key_fetch {
    namespace {
        auto fail_err(Error e, unsigned status = 0) noexcept -> std::unexpected<Failure> { return std::unexpected(Failure{e, status}); }
        auto ascii_lower(char c) noexcept -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }
        auto equal_ci(std::string_view a, std::string_view b) noexcept -> bool {
            return a.size() == b.size() && std::ranges::equal(a, b, [](char x, char y) { return ascii_lower(x) == ascii_lower(y); });
        }
        auto decode_mkey_raw(std::string_view text, bool& all_zero) noexcept
            -> std::expected<control::KeyBytes, Failure> {
            all_zero = false;
            constexpr std::string_view prefix = "mkey:";
            if (text.size() != prefix.size() + 64 || !text.starts_with(prefix))
                return fail_err(Error::invalid_key);
            control::KeyBytes out{};
            bool any_nonzero = false;
            for (std::size_t i = 0; i < 32; ++i) {
                int hi = nibble(text[prefix.size() + 2 * i]);
                int lo = nibble(text[prefix.size() + 2 * i + 1]);
                if (hi < 0 || lo < 0) return fail_err(Error::invalid_key);
                out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
                if (out[i] != 0) any_nonzero = true;
            }
            all_zero = !any_nonzero;
            return out;
        }

        auto valid_hostname(std::string_view name) noexcept -> bool {
            if (name.empty() || name.size() > 253 || name.front() == '.' || name.back() == '.')
                return false;
            std::size_t pos = 0;
            while (pos < name.size()) {
                auto dot = name.find('.', pos);
                auto label = (dot == std::string_view::npos) ? name.substr(pos) : name.substr(pos, dot - pos);
                if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-')
                    return false;
                for (char c : label) {
                    bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                              (c >= 'A' && c <= 'Z') || c == '-';
                    if (!ok) return false;
                }
                if (dot == std::string_view::npos) break;
                pos = dot + 1;
            }
            return true;
        }

        auto valid_base_path(std::string_view path) noexcept -> bool {
            if (path.empty()) return true;
            if (path.front() != '/') return false;
            std::size_t seg_start = 1;
            for (std::size_t i = 0; i < path.size(); ++i) {
                unsigned char c = static_cast<unsigned char>(path[i]);
                if (c < 0x21 || c > 0x7e || c == '?' || c == '#' || c == '\\') return false;
                if (i > 0 && path[i] == '/' && path[i - 1] == '/') return false;
                if (i > 0 && path[i] == '/') {
                    auto seg = path.substr(seg_start, i - seg_start);
                    if (seg == "." || seg == "..") return false;
                    seg_start = i + 1;
                }
            }
            if (seg_start < path.size()) {
                auto last = path.substr(seg_start);
                if (last == "." || last == "..") return false;
            }
            return true;
        }

        auto parse_port(std::string_view text) noexcept -> std::optional<std::uint16_t> {
            if (text.empty() || text.size() > 5 || text.front() == '0') return std::nullopt;
            unsigned value = 0;
            auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
            if (ec != std::errc{} || end != text.data() + text.size() || value == 0 || value > 65535)
                return std::nullopt;
            return static_cast<std::uint16_t>(value);
        }

        auto decode_json_string(std::string_view raw) -> std::expected<std::string_view, Failure> {
            if (raw.size() < 2 || raw.front() != '"' || raw.back() != '"')
                return fail_err(Error::schema);
            std::string_view out;
            if (!json::read(out, raw) || out.contains('\\'))
                return fail_err(Error::schema);
            return out;
        }
    }

    auto ParsedControlUrl::key_path(std::uint16_t capability_version) const -> std::string {
        std::string path;
        path.reserve(base_path.size()+12);
        path.append(base_path).append("/key?v=");
        append_decimal(path,capability_version);
        return path;
    }
    auto ParsedControlUrl::ts2021_path() const -> std::string { return base_path + "/ts2021"; }
    auto normalize_control_url(std::string_view url) noexcept -> std::string_view { return url.empty() ? default_control_url : url; }

    auto parse_control_url(std::string_view url, bool allow_insecure_http) noexcept
        -> std::expected<ParsedControlUrl, Failure> {
        try {
            url = normalize_control_url(url);
            if (url.size() > max_url_bytes) return fail_err(Error::invalid_url);
            for (unsigned char c : url) {
                if (c < 0x21 || c > 0x7e) return fail_err(Error::invalid_url);
            }
            auto scheme_sep = url.find("://");
            if (scheme_sep == std::string_view::npos) return fail_err(Error::invalid_url);
            auto raw_scheme = url.substr(0, scheme_sep);
            bool use_tls = false;
            if (equal_ci(raw_scheme, "https")) {
                use_tls = true;
            } else if (equal_ci(raw_scheme, "http")) {
                if (!allow_insecure_http) return fail_err(Error::insecure_scheme);
                use_tls = false;
            } else {
                return fail_err(Error::invalid_url);
            }
            auto rest = url.substr(scheme_sep + 3);
            if (rest.empty() || rest.contains('?') || rest.contains('#'))
                return fail_err(Error::invalid_url);
            auto slash = rest.find('/');
            auto raw_authority = (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
            auto raw_path = (slash == std::string_view::npos) ? std::string_view{} : rest.substr(slash);
            if (raw_authority.empty() || raw_authority.contains('@'))
                return fail_err(Error::invalid_url);

            std::uint16_t default_port = use_tls ? 443 : 80;
            std::uint16_t port = default_port;
            std::string host;
            bool is_ip = false;

            if (raw_authority.front() == '[') {
                auto close = raw_authority.find(']');
                if (close == std::string_view::npos || close <= 1) return fail_err(Error::invalid_url);
                auto ip_text = raw_authority.substr(1, close - 1);
                if (ip_text.contains('%')) return fail_err(Error::invalid_url);
                auto parsed_ip = ParseScope::parse_ip(ip_text);
                if (!parsed_ip || parsed_ip->size != 16) return fail_err(Error::invalid_url);
                host = std::string(ip_text);
                is_ip = true;
                if (close + 1 < raw_authority.size()) {
                    if (raw_authority[close + 1] != ':') return fail_err(Error::invalid_url);
                    auto p = parse_port(raw_authority.substr(close + 2));
                    if (!p) return fail_err(Error::invalid_url);
                    port = *p;
                }
            } else {
                auto colon = raw_authority.find(':');
                auto host_view = (colon == std::string_view::npos) ? raw_authority : raw_authority.substr(0, colon);
                if (colon != std::string_view::npos) {
                    if (raw_authority.find(':', colon + 1) != std::string_view::npos)
                        return fail_err(Error::invalid_url);
                    auto p = parse_port(raw_authority.substr(colon + 1));
                    if (!p) return fail_err(Error::invalid_url);
                    port = *p;
                }
                if (auto parsed_ip = ParseScope::parse_ip(host_view)) {
                    if (parsed_ip->size != 4) return fail_err(Error::invalid_url);
                    host = std::string(host_view);
                    is_ip = true;
                } else {
                    if (!valid_hostname(host_view)) return fail_err(Error::invalid_url);
                    host.resize(host_view.size());
                    for (std::size_t i = 0; i < host_view.size(); ++i) host[i] = ascii_lower(host_view[i]);
                }
            }

            while (raw_path.size() > 1 && raw_path.ends_with('/')) raw_path.remove_suffix(1);
            if (raw_path == "/") raw_path = {};
            if (!valid_base_path(raw_path)) return fail_err(Error::invalid_url);

            auto authority=http_authority(host,port,default_port);
            return ParsedControlUrl{use_tls, is_ip, use_tls ? "https" : "http", std::move(host), port,
                                    std::move(authority), std::string(raw_path)};
        } catch (...) { return fail_err(Error::size); }
    }

    auto parse_machine_public_key(std::string_view text) noexcept
        -> std::expected<control::ControlPublic, Failure> {
        bool all_zero = false;
        auto raw = decode_mkey_raw(text, all_zero);
        if (!raw) return std::unexpected(raw.error());
        if (all_zero) return fail_err(Error::zero_key);
        auto key = control::ControlPublic::from_bytes(*raw);
        if (!key) return fail_err(Error::invalid_key);
        return *key;
    }

    auto format_machine_public_key(control::ControlPublic const& key) -> std::string {
        constexpr std::string_view hex = "0123456789abcdef";
        std::string out = "mkey:";
        out.reserve(5 + 64);
        for (auto b : key.view()) {
            out.push_back(hex[b >> 4]);
            out.push_back(hex[b & 0x0f]);
        }
        return out;
    }

    auto encode_key_request(ParsedControlUrl const& target, std::uint16_t capability_version) noexcept
        -> std::expected<std::string, Failure> {
        if (capability_version == 0) return fail_err(Error::invalid_version);
        if (target.authority.empty() || target.authority.size() > 512 ||
            !valid_base_path(target.base_path))
            return fail_err(Error::invalid_url);
        for (unsigned char c : target.authority) {
            if (c < 0x21 || c > 0x7e) return fail_err(Error::invalid_url);
        }
        try {
            constexpr std::string_view prefix="GET ",path="/key?v=",host=" HTTP/1.1\r\nHost: ";
            constexpr std::string_view tail="\r\nAccept: application/json\r\nConnection: close\r\n\r\n";
            std::string request;
            request.reserve(prefix.size()+target.base_path.size()+path.size()+5+host.size()+target.authority.size()+tail.size());
            request.append(prefix).append(target.base_path).append(path);
            append_decimal(request,capability_version);
            request.append(host).append(target.authority).append(tail);
            return request;
        } catch (...) { return fail_err(Error::size); }
    }

    auto parse_key_response_json(std::span<std::uint8_t const> body) noexcept
        -> std::expected<ControlPublicKeys, Failure> {
        return parse_key_response_json(
            std::string_view(reinterpret_cast<char const*>(body.data()), body.size()));
    }

    auto parse_key_response_json(std::string_view body) noexcept
        -> std::expected<ControlPublicKeys, Failure> {
        if (body.empty() || body.size() > max_key_response_bytes) return fail_err(Error::size);
        auto trimmed = tailscale::json::trim(body);
        if (!trimmed.starts_with('{')) return fail_err(Error::json);
        try {
            json::Fields fields;
            if (!json::read(fields, body)) return fail_err(Error::json);
            std::optional<std::string_view> pub_raw;
            std::optional<std::string_view> legacy_raw;
            for (std::size_t i = 0; i < fields.size(); ++i) {
                if (fields[i].first.contains('\\')) return fail_err(Error::schema);
                for (std::size_t j = 0; j < i; ++j) {
                    if (fields[i].first == fields[j].first) return fail_err(Error::duplicate);
                }
                if (fields[i].first == "publicKey") pub_raw = tailscale::json::trim(fields[i].second.str);
                else if (fields[i].first == "legacyPublicKey") legacy_raw = tailscale::json::trim(fields[i].second.str);
            }
            if (!pub_raw || pub_raw->empty() || *pub_raw == "null") return fail_err(Error::invalid_key);
            auto pub_str = decode_json_string(*pub_raw);
            if (!pub_str) return std::unexpected(pub_str.error());
            auto pub_key = parse_machine_public_key(*pub_str);
            if (!pub_key) return std::unexpected(pub_key.error());

            std::optional<control::ControlPublic> legacy_key;
            if (legacy_raw && !legacy_raw->empty() && *legacy_raw != "null") {
                auto leg_str = decode_json_string(*legacy_raw);
                if (!leg_str) return std::unexpected(leg_str.error());
                if (!leg_str->empty()) {
                    bool all_zero = false;
                    auto raw_bytes = decode_mkey_raw(*leg_str, all_zero);
                    if (!raw_bytes) return std::unexpected(raw_bytes.error());
                    if (!all_zero) {
                        auto parsed = control::ControlPublic::from_bytes(*raw_bytes);
                        if (!parsed) return fail_err(Error::invalid_key);
                        legacy_key = *parsed;
                    }
                }
            }
            return ControlPublicKeys{*pub_key, legacy_key};
        } catch (...) {
            return fail_err(Error::size);
        }
    }

}
