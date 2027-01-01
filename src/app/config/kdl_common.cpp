module config.kdl_common;
import std;
import encoding.hex;
import glaze;
import platform.ip_address;
import platform.platform_defaults;

namespace config::kdl {
    auto error(std::initializer_list<std::string_view> parts) -> std::unexpected<std::string> {
        std::size_t size = 0;
        for (auto part : parts) size += part.size();
        std::string text;
        text.reserve(size);
        for (auto part : parts) text.append(part);
        return std::unexpected(std::move(text));
    }
    auto error(std::string_view first, std::string_view second) -> std::unexpected<std::string> {
        return error({first, second});
    }
    auto error(std::string_view first, std::string_view second, std::string_view third) -> std::unexpected<std::string> {
        return error({first, second, third});
    }
    auto error(std::string text) -> std::unexpected<std::string> { return std::unexpected(std::move(text)); }
    auto string(Value const& value) -> std::string const* {
        return value.tag ? nullptr : std::get_if<std::string>(&value.data);
    }
    auto argument(Node const& node) -> std::string const* {
        if (node.tag || node.arguments.size() != 1) return nullptr;
        return string(node.arguments.front());
    }
    auto property(Node const& node, std::string_view name) -> Value const* {
        for (auto const& [key, value] : node.properties) if (key == name) return &value;
        return nullptr;
    }
    auto text_property(Node const& node, std::string_view name) -> std::string const* {
        auto value = property(node, name);
        return value ? string(*value) : nullptr;
    }
    auto optional_text(Value const* value, bool& valid) noexcept -> std::string const* {
        if (!value) return nullptr;
        auto text = string(*value);
        if (!text) valid = false;
        return text;
    }
    auto parse_subnet(std::string_view text, SubnetMode mode) -> std::expected<ParsedSubnet, SubnetError> {
        auto slash = text.find('/');
        auto ip = platform::parse_ip_address(text.substr(0, slash));
        if (!ip) return std::unexpected(SubnetError::address);
        unsigned bits = ip->size * 8u;
        if (slash != text.npos) {
            auto suffix = text.substr(slash + 1);
            auto [end, ec] = std::from_chars(suffix.data(), suffix.data() + suffix.size(), bits);
            if (ec != std::errc{} || end != suffix.data() + suffix.size() || bits > ip->size * 8u)
                return std::unexpected(SubnetError::prefix);
        } else if (mode == SubnetMode::match) return std::unexpected(SubnetError::prefix);
        // Match conditions preserve host bits. A client subnet sent upstream is canonicalized.
        if (mode == SubnetMode::network) {
            auto whole = bits / 8, remaining = bits % 8;
            if (remaining) ip->bytes[whole++] &= static_cast<std::uint8_t>(0xffu << (8 - remaining));
            std::fill(ip->bytes.begin() + whole, ip->bytes.end(), 0);
        }
        return ParsedSubnet{ip->bytes, ip->size, static_cast<std::uint8_t>(bits)};
    }
    auto PropertyIndex::collect(Node const& node, std::span<Value const*> values) const noexcept -> bool {
        std::ranges::fill(values, nullptr);
        if (values.size() != keys.size()) return false;
        bool valid = true;
        for (auto const& [key, value] : node.properties) {
            if (key.size() > longest) { valid = false; continue; }
            auto pos = bucket(key);
            while (slots[pos] && keys[slots[pos] - 1] != key)
                pos = (pos + 1) % slots.size();
            if (!slots[pos] || values[slots[pos] - 1]) valid = false;
            else values[slots[pos] - 1] = &value;
        }
        return valid;
    }
    auto scalar(Node const& node) -> std::string const* {
        return node.properties.empty() && node.children.empty() ? argument(node) : nullptr;
    }
    auto integer(Value const& value) -> std::optional<std::uint64_t> {
        if (value.tag) return {};
        if (auto number = std::get_if<std::uint64_t>(&value.data)) return *number;
        if (auto number = std::get_if<std::int64_t>(&value.data); number && *number >= 0)
            return static_cast<std::uint64_t>(*number);
        return {};
    }
    auto connect_timeout(Node const& node) -> std::optional<std::uint32_t> {
        if (node.tag || node.arguments.size()!=1 || !node.properties.empty() || !node.children.empty()) return {};
        auto value=integer(node.arguments.front());
        if (!value || !*value || *value>3600000) return {};
        return static_cast<std::uint32_t>(*value);
    }
    auto valid_name(std::string_view name) -> bool {
        return !name.empty() && name.size() <= 255 && name.find('\0') == std::string_view::npos;
    }
    auto is_windows_absolute_path(std::string_view path) noexcept -> bool {
        if (path.empty() || path.find('\0') != path.npos) return false;
        auto is_drive_letter = [](char c) noexcept {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        };
        if (path.size() >= 3 && is_drive_letter(path[0]) && path[1] == ':' && (path[2] == '\\' || path[2] == '/'))
            return true;
        if (path.size() >= 5 && path[0] == '\\' && path[1] == '\\') {
            auto rest = path.substr(2);
            bool extended = false;
            if (rest.starts_with("?\\")) {
                extended = true;
                auto tail = rest.substr(2);
                if (tail.size() >= 3 && is_drive_letter(tail[0]) && tail[1] == ':' && tail[2] == '\\')
                    return true;
                if (tail.starts_with("UNC\\") || tail.starts_with("unc\\")) rest = tail.substr(4);
                else return false;
            }
            if (extended && rest.find('/') != std::string_view::npos) return false;
            auto sep = rest.find('\\');
            if (sep == 0 || sep == rest.npos || sep + 1 >= rest.size()) return false;
            auto server = rest.substr(0, sep);
            if (server == "." || server == ".." || server.find('/') != std::string_view::npos) return false;
            auto share_rest = rest.substr(sep + 1);
            auto share_end = share_rest.find_first_of("\\/");
            auto share = share_end == std::string_view::npos ? share_rest : share_rest.substr(0, share_end);
            return !share.empty() && share != "." && share != "..";
        }
        return false;
    }
    auto is_posix_absolute_path(std::string_view path) noexcept -> bool {
        return !path.empty() && path.find('\0') == path.npos && path.front() == '/';
    }
    auto absolute_path(std::string_view path) noexcept -> bool {
        return platform::kIsWindows ? is_windows_absolute_path(path) : is_posix_absolute_path(path);
    }
    auto parse_endpoint_node(Node const& child, std::string& host, std::uint16_t& port,
                             std::string_view label) -> std::expected<void, std::string> {
        auto h = text_property(child, "host");
        auto pval = property(child, "port");
        auto p = pval ? integer(*pval) : std::nullopt;
        if (child.tag || !child.arguments.empty() || !child.children.empty() || child.properties.size() != 2 ||
            !h || !endpoint_name(*h) || !p || !*p || *p > 65535)
            return error("invalid ", label);
        host = *h;
        port = static_cast<std::uint16_t>(*p);
        return {};
    }
    auto endpoint_name(std::string_view name) -> bool {
        return !name.empty() && name.size() <= 253 && std::all_of(name.begin(), name.end(),
            [](unsigned char c) { return c >= 33 && c <= 126; });
    }
    auto value(Node const& node) -> Value const* {
        return !node.tag && node.properties.empty() && node.children.empty() && node.arguments.size()==1 && !node.arguments.front().tag ? &node.arguments.front() : nullptr;
    }
    auto integer(Node const& node) -> std::optional<std::uint64_t> { auto item=value(node); return item ? integer(*item) : std::nullopt; }
    auto boolean(Node const& node) -> std::optional<bool> { auto item=value(node); auto flag=item ? std::get_if<bool>(&item->data) : nullptr; return flag ? std::optional(*flag) : std::nullopt; }
    auto read_document(std::string_view input, std::size_t limit) -> std::expected<glaze::KdlDocument, std::string> {
        if (limit && input.size()>limit) return error(std::format("configuration exceeds {} bytes", limit));
        auto document=glaze::read_kdl_document(input);
        if (!document) return error(glaze::format_error(document.error(),input));
        return std::move(*document);
    }
    auto parse_shared_inbound_tls_field(Node const& field, std::string& provider, std::string& ech_key,
        std::vector<std::string>* alpn, bool& cert_hot_reload, bool& reload_seen) -> std::expected<bool, std::string> {
        if (field.name == "certificate-provider") {
            auto v = scalar(field);
            if (!provider.empty() || !v || !valid_name(*v))
                return error("invalid or duplicate TLS certificate-provider");
            provider = *v;
            return true;
        }
        if (field.name == "ech-key-file") {
            auto v = scalar(field);
            if (!ech_key.empty() || !v || !absolute_path(*v))
                return error("TLS ech-key-file requires one absolute path");
            ech_key = *v;
            return true;
        }
        if (alpn && field.name == "alpn") {
            if (auto ok = parse_alpn_list(field, *alpn); !ok) return std::unexpected(std::move(ok.error()));
            return true;
        }
        if (field.name == "cert-hot-reload") {
            auto v = boolean(field);
            if (reload_seen || !v) return error("invalid or duplicate TLS cert-hot-reload");
            cert_hot_reload = *v;
            reload_seen = true;
            return true;
        }
        return false;
    }

    auto parse_inbound_tls(Node const& node, std::string& cert, std::string& key, std::string& provider,
        std::string& ech_key, bool& cert_hot_reload, std::vector<std::string>* alpn) -> std::expected<void, std::string> {
        if (node.tag || !node.arguments.empty() || !node.properties.empty())
            return error("invalid inbound TLS block");
        bool reload_seen = false;
        for (auto const& field : node.children) {
            auto matched = parse_shared_inbound_tls_field(field, provider, ech_key, alpn, cert_hot_reload, reload_seen);
            if (!matched) return std::unexpected(std::move(matched.error()));
            if (*matched) continue;
            if (field.name == "alpn") return error("inbound does not support custom TLS alpn");
            auto path = scalar(field);
            if (!path || !absolute_path(*path)) return error("inbound TLS requires absolute file paths");
            if (field.name == "certificate-file" && cert.empty()) cert = *path;
            else if (field.name == "private-key-file" && key.empty()) key = *path;
            else return error("unsupported or duplicate inbound TLS field: ", field.name);
        }
        if (!provider.empty()) {
            if (!cert.empty() || !key.empty() || cert_hot_reload)
                return error("TLS certificate-provider cannot be combined with static cert/key or cert-hot-reload");
        } else if (cert.empty() || key.empty()) {
            return error("inbound TLS requires certificate-file and private-key-file or certificate-provider");
        }
        return {};
    }

    auto parse_certificate_sha256(Node const& field, std::vector<std::array<std::uint8_t, 32>>& out)
        -> std::expected<void, std::string> {
        if (field.tag || !field.properties.empty() || !field.children.empty() ||
            field.arguments.empty())
            return error("certificate-sha256 requires at least one hexadecimal fingerprint");
        for (auto const& arg : field.arguments) {
            auto text=string(arg);
            if (!text || (text->size()!=64 && text->size()!=95))
                return error("invalid certificate-sha256 fingerprint length");
            std::array<std::uint8_t,32> bytes{};
            auto stride=text->size()==64 ? 2u : 3u;
            for (std::size_t i=0;i<bytes.size();++i) {
                auto begin=text->data()+i*stride;
                auto [end,ec]=std::from_chars(begin,begin+2,bytes[i],16);
                if (ec!=std::errc{} || end!=begin+2 || (stride==3 && i+1<bytes.size() && begin[2]!=':'))
                    return error("invalid certificate-sha256 fingerprint");
            }
            out.push_back(bytes);
        }
        return {};
    }
    auto parse_hex_bytes(std::string_view text, std::span<std::uint8_t> out) -> std::optional<std::size_t> {
        if (text.empty() || (text.size() % 2) != 0 || text.size() / 2 > out.size()) return {};
        if (!encoding::hex_decode(text, out.first(text.size() / 2))) return {};
        return text.size() / 2;
    }
    auto parse_duration_ms(std::string_view text) -> std::optional<std::uint32_t> {
        if (text.empty() || text.size() > 32) return {};
        std::uint64_t total_ms = 0;
        std::size_t pos = 0;
        while (pos < text.size()) {
            if (text[pos] < '0' || text[pos] > '9') return {};
            std::uint64_t whole = 0;
            while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
                if (whole > 1000000000ull) return {};
                whole = whole * 10 + static_cast<std::uint64_t>(text[pos++] - '0');
            }
            double frac = 0.0;
            if (pos < text.size() && text[pos] == '.') {
                ++pos;
                if (pos >= text.size() || text[pos] < '0' || text[pos] > '9') return {};
                double scale = 0.1;
                while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
                    frac += static_cast<double>(text[pos++] - '0') * scale;
                    scale *= 0.1;
                }
            }
            auto ustart = pos;
            while (pos < text.size() && ((text[pos] >= 'a' && text[pos] <= 'z') || (text[pos] >= 'A' && text[pos] <= 'Z'))) ++pos;
            auto unit = text.substr(ustart, pos - ustart);
            double mult = 0.0;
            if (unit == "ms") mult = 1.0;
            else if (unit == "s") mult = 1000.0;
            else if (unit == "m") mult = 60000.0;
            else if (unit == "h") mult = 3600000.0;
            else return {};
            double seg = (static_cast<double>(whole) + frac) * mult;
            if (seg < 0.0 || seg > 360000000.0) return {};
            total_ms += static_cast<std::uint64_t>(seg + 0.5);
            if (total_ms > 360000000ull) return {};
        }
        if (total_ms == 0 || total_ms > std::numeric_limits<std::uint32_t>::max()) return {};
        return static_cast<std::uint32_t>(total_ms);
    }
    auto parse_port_list(std::string_view text) -> std::optional<std::vector<std::uint16_t>> {
        auto trim = [](std::string_view s) noexcept {
            while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
            while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
            return s;
        };
        text = trim(text);
        std::vector<std::uint16_t> out;
        if (text.empty() || text == "none" || text == "NONE") return out;
        std::size_t pos = 0;
        while (pos <= text.size()) {
            auto comma = text.find(',', pos);
            auto tok = trim(comma == text.npos ? text.substr(pos) : text.substr(pos, comma - pos));
            if (tok.empty()) return {};
            unsigned val = 0;
            auto [ptr, ec] = std::from_chars(tok.data(), tok.data() + tok.size(), val);
            if (ec != std::errc{} || ptr != tok.data() + tok.size() || val == 0 || val > 65535u) return {};
            auto port = static_cast<std::uint16_t>(val);
            if (!std::ranges::contains(out, port)) out.push_back(port);
            if (comma == text.npos) break;
            pos = comma + 1;
        }
        return out;
    }
    auto parse_rules_block_options(Node const& child) -> std::expected<RulesBlockOptions, std::string> {
        auto timeout = property(child, "sniff-timeout-ms"), unknown_prop = property(child, "unknown"),
             udp_value = property(child, "udp"), max_pkt_p = property(child, "sniff-max-packets"),
             max_byt_p = property(child, "sniff-max-bytes"), max_flw_p = property(child, "sniff-max-flows"),
             skip_p = property(child, "sniff-skip-ports");
        auto number = timeout ? integer(*timeout) : std::optional<std::uint64_t>{300};
        auto unknown_str = unknown_prop ? string(*unknown_prop) : nullptr;
        std::string_view unknown = unknown_str ? std::string_view(*unknown_str) : "skip";
        auto udp = udp_value && !udp_value->tag ? std::get_if<bool>(&udp_value->data) : nullptr;
        auto max_pkt = max_pkt_p ? integer(*max_pkt_p) : std::optional<std::uint64_t>{16};
        auto max_byt = max_byt_p ? integer(*max_byt_p) : std::optional<std::uint64_t>{65535};
        auto max_flw = max_flw_p ? integer(*max_flw_p) : std::optional<std::uint64_t>{0};
        auto skip_str = skip_p ? string(*skip_p) : nullptr;
        auto skip_ports = skip_str ? parse_port_list(*skip_str) : std::optional<std::vector<std::uint16_t>>{};
        std::size_t expected_opts = std::size_t{bool(timeout)} + bool(unknown_prop) + bool(udp_value) +
            bool(max_pkt_p) + bool(max_byt_p) + bool(max_flw_p) + bool(skip_p);
        if (child.tag || !child.arguments.empty() || child.properties.size() != expected_opts ||
            (unknown_prop && !unknown_str) || (udp_value && !udp) || !number || !*number || *number > 10000 ||
            !max_pkt || *max_pkt > 0xffffffffull || !max_byt || *max_byt > 0xffffffffull ||
            !max_flw || *max_flw > 0xffffffffull || (skip_p && (!skip_str || !skip_ports)) ||
            (unknown != "skip" && unknown != "pause"))
            return error("invalid routing rules options");
        return RulesBlockOptions{static_cast<std::uint32_t>(*number), unknown == "skip", !udp_value || *udp,
            static_cast<std::uint32_t>(*max_pkt), static_cast<std::uint32_t>(*max_byt),
            static_cast<std::uint32_t>(*max_flw), std::move(skip_ports)};
    }

    auto parse_alpn_list(Node const& node, std::vector<std::string>& out) -> std::expected<void, std::string> {
        if (node.tag || !node.properties.empty() || !node.children.empty() || node.arguments.empty())
            return error("alpn requires at least one protocol string argument");
        for (auto const& arg : node.arguments) {
            auto text = string(arg);
            if (!text || text->empty() || text->size() > 255 || text->find('\0') != std::string::npos ||
                std::ranges::any_of(*text, [](unsigned char c) { return c < 33 || c > 126; }))
                return error("alpn protocol must be 1..255 printable ASCII bytes");
            if (std::ranges::contains(out, *text))
                return error("duplicate alpn protocol: ", *text);
            out.push_back(*text);
        }
        return {};
    }

    auto parse_host_port_endpoint(std::string_view spec) -> std::optional<std::pair<std::string, std::uint16_t>> {
        if (spec.empty() || spec.size() > 260) return {};
        for (unsigned char c : spec)
            if (c < 33 || c > 126) return {};
        auto parsed = platform::split_host_port(spec, true);
        if (!parsed || !endpoint_name(parsed->host) || !parsed->port) return {};
        return std::pair{std::string(parsed->host), parsed->port};
    }
}
