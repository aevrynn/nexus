module tailscale.control_key_fetch;
import std;
import containers.inplace_vector;
import encoding.hex;
import glaze;
import tailscale.json;
import http.connect;
import http.header;
import platform.ip_address;
import tailscale.control;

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
                int hi = encoding::hex_value(text[prefix.size() + 2 * i]);
                int lo = encoding::hex_value(text[prefix.size() + 2 * i + 1]);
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

    auto ParsedControlUrl::key_path(std::uint16_t capability_version) const -> std::string { return std::format("{}/key?v={}", base_path, capability_version); }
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
            bool is_v6 = false;

            if (raw_authority.front() == '[') {
                auto close = raw_authority.find(']');
                if (close == std::string_view::npos || close <= 1) return fail_err(Error::invalid_url);
                auto ip_text = raw_authority.substr(1, close - 1);
                if (ip_text.contains('%')) return fail_err(Error::invalid_url);
                auto parsed_ip = platform::parse_ip_address(ip_text);
                if (!parsed_ip || parsed_ip->size != 16) return fail_err(Error::invalid_url);
                host = std::string(ip_text);
                is_ip = true;
                is_v6 = true;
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
                if (auto parsed_ip = platform::parse_ip_address(host_view)) {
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

            std::string authority = is_v6
                ? ((port == default_port) ? std::format("[{}]", host) : std::format("[{}]:{}", host, port))
                : ((port == default_port) ? host : std::format("{}:{}", host, port));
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
            !http::valid_header_field_value(target.authority) || !valid_base_path(target.base_path))
            return fail_err(Error::invalid_url);
        for (unsigned char c : target.authority) {
            if (c < 0x21 || c > 0x7e) return fail_err(Error::invalid_url);
        }
        try {
            return std::format("GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
                               target.key_path(capability_version), target.authority);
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

    auto KeyHttpResponseDecoder::fail(Failure f) noexcept -> void {
        stage_ = Stage::failed;
        failure_ = f;
    }

    auto KeyHttpResponseDecoder::parse_headers() noexcept -> bool {
        auto inspected = http::inspect_header(header_buf_);
        if (inspected.status == http::HeaderStatus::incomplete) return true;
        if (inspected.status == http::HeaderStatus::too_large) { fail({Error::size}); return false; }
        if (inspected.status != http::HeaderStatus::complete) { fail({Error::http_header}); return false; }

        auto line = inspected.first;
        if ((!line.starts_with("HTTP/1.1 ") && !line.starts_with("HTTP/1.0 ")) ||
            line.size() < 12 || (line.size() > 12 && line[12] != ' ') ||
            !http::valid_header_field_value(line)) {
            fail({Error::http_header});
            return false;
        }
        unsigned code = 0;
        auto status_text = line.substr(9, 3);
        auto [end, ec] = std::from_chars(status_text.data(), status_text.data() + status_text.size(), code);
        if (ec != std::errc{} || end != status_text.data() + status_text.size() || code < 100 || code > 599) {
            fail({Error::http_header});
            return false;
        }
        status_ = code;

        bool saw_cl = false, saw_te = false;
        std::uint64_t content_length = 0;
        http::HeaderFieldCursor cursor(inspected.field_lines);
        for (;;) {
            auto step = cursor.next();
            if (step.status == http::HeaderFieldStatus::end) break;
            if (step.status != http::HeaderFieldStatus::field) { fail({Error::http_header}); return false; }
            auto [name, value] = step.field;
            if (equal_ci(name, "content-length")) {
                if (saw_cl || value.empty()) { fail({Error::http_header}); return false; }
                std::uint64_t n = 0;
                auto [p, e] = std::from_chars(value.data(), value.data() + value.size(), n);
                if (e != std::errc{} || p != value.data() + value.size()) { fail({Error::http_header}); return false; }
                saw_cl = true;
                content_length = n;
            } else if (equal_ci(name, "transfer-encoding")) {
                if (saw_te || !equal_ci(value, "chunked")) { fail({Error::http_body}); return false; }
                saw_te = true;
            } else if (equal_ci(name, "content-encoding")) {
                if (!equal_ci(value, "identity")) { fail({Error::http_body}); return false; }
            }
        }
        if (saw_cl && saw_te) { fail({Error::http_header}); return false; }
        if (status_ != 200) { fail({Error::http_status, status_}); return false; }
        if (saw_cl && content_length > max_key_response_bytes) { fail({Error::size}); return false; }

        std::string_view leftover(header_buf_.data() + inspected.consumed, header_buf_.size() - inspected.consumed);
        if (saw_te) {
            stage_ = Stage::chunked;
        } else if (saw_cl) {
            expected_length_ = content_length;
            stage_ = (expected_length_ == 0) ? Stage::complete : Stage::fixed;
        } else {
            stage_ = Stage::close_delimited;
        }
        if (!leftover.empty()) {
            std::string remainder(leftover);
            header_buf_.clear();
            return consume_body(remainder);
        }
        header_buf_.clear();
        return true;
    }

    auto KeyHttpResponseDecoder::consume_body(std::string_view data) noexcept -> bool {
        if (stage_ == Stage::complete) {
            if (!data.empty()) { fail({Error::http_body}); return false; }
            return true;
        }
        if (stage_ == Stage::fixed) {
            if (data.size() > expected_length_ - body_buf_.size()) { fail({Error::http_body}); return false; }
            body_buf_.append(data);
            if (body_buf_.size() == expected_length_) stage_ = Stage::complete;
            return true;
        }
        if (stage_ == Stage::close_delimited) {
            if (data.size() > max_key_response_bytes - body_buf_.size()) { fail({Error::size}); return false; }
            body_buf_.append(data);
            return true;
        }
        if (stage_ == Stage::chunked) {
            std::string decoded;
            while (!data.empty()) {
                auto slice = data.substr(0, std::min<std::size_t>(data.size(), 4096));
                decoded.clear();
                auto step = chunk_decoder_.consume_some(slice, decoded);
                if (step.status == http::ChunkStatus::malformed) { fail({Error::http_body}); return false; }
                if (decoded.size() > max_key_response_bytes - body_buf_.size()) { fail({Error::size}); return false; }
                body_buf_.append(decoded);
                data.remove_prefix(step.consumed);
                if (step.status == http::ChunkStatus::complete) {
                    if (!data.empty()) { fail({Error::http_body}); return false; }
                    stage_ = Stage::complete;
                    return true;
                }
                if (step.consumed == 0) { fail({Error::http_body}); return false; }
            }
            return true;
        }
        fail({Error::http_body});
        return false;
    }

    auto KeyHttpResponseDecoder::feed(std::span<std::uint8_t const> bytes) noexcept
        -> std::expected<bool, Failure> {
        if (failure_) return std::unexpected(*failure_);
        if (stage_ == Stage::complete) {
            if (!bytes.empty()) { fail({Error::http_body}); return std::unexpected(*failure_); }
            return true;
        }
        try {
            std::string_view view(reinterpret_cast<char const*>(bytes.data()), bytes.size());
            if (stage_ == Stage::header) {
                std::size_t budget = header_buf_.size() < http::max_header_bytes
                    ? http::max_header_bytes - header_buf_.size() : 0;
                std::size_t take = std::min(view.size(), budget);
                header_buf_.append(view.substr(0, take));
                std::string_view tail = view.substr(take);
                if (!parse_headers()) return std::unexpected(*failure_);
                if (stage_ == Stage::header && !tail.empty()) {
                    fail({Error::size});
                    return std::unexpected(*failure_);
                }
                if (!tail.empty() && !consume_body(tail)) return std::unexpected(*failure_);
                return stage_ == Stage::complete;
            }
            if (!consume_body(view)) return std::unexpected(*failure_);
            return stage_ == Stage::complete;
        } catch (...) {
            fail({Error::size});
            return std::unexpected(*failure_);
        }
    }

    auto KeyHttpResponseDecoder::finish() noexcept -> std::expected<ControlPublicKeys, Failure> {
        if (failure_) return std::unexpected(*failure_);
        if (stage_ == Stage::close_delimited) stage_ = Stage::complete;
        if (stage_ != Stage::complete) {
            fail({Error::truncated});
            return std::unexpected(*failure_);
        }
        return parse_key_response_json(body_buf_);
    }

    auto parse_http_key_response(std::span<std::uint8_t const> wire) noexcept
        -> std::expected<ControlPublicKeys, Failure> {
        KeyHttpResponseDecoder decoder;
        auto fed = decoder.feed(wire);
        if (!fed) return std::unexpected(fed.error());
        return decoder.finish();
    }
}
