module provider:detail;
import std;
import functional;
import encoding.base64;
import encoding.hex;
import encoding.json;
import platform.ip_address;
import rules.regex;
import provider.kdl_escape;
import provider.secret_file;
import provider.types;

namespace provider::detail {
    inline auto trim(std::string_view s) noexcept -> std::string_view {
        while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
        while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
        return s;
    }

    inline auto lower_ascii(std::string_view s) -> std::string {
        std::string out(s);
        for (auto& c : out) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
        return out;
    }

    inline auto hex_val(char c) noexcept -> int {
        return encoding::hex_value(c);
    }

    inline auto hex_encode(std::span<std::uint8_t const> bytes) -> std::string {
        return encoding::hex_encode(bytes);
    }

    inline auto percent_decode(std::string_view in) -> std::string {
        std::string out;
        out.reserve(in.size());
        for (std::size_t i = 0; i < in.size(); ++i) {
            if (in[i] == '%' && i + 2 < in.size()) {
                int hi = hex_val(in[i + 1]), lo = hex_val(in[i + 2]);
                if (hi >= 0 && lo >= 0) {
                    out.push_back(static_cast<char>((hi << 4) | lo));
                    i += 2;
                    continue;
                }
            }
            out.push_back(in[i]);
        }
        return out;
    }

    inline auto base64_decode(std::string_view in) -> std::optional<std::string> {
        return encoding::decode_base64_flexible(in);
    }

    inline auto split_host_port(std::string_view hp) -> std::expected<std::pair<std::string, std::uint16_t>, std::string> {
        auto parsed = platform::split_host_port(hp);
        if (!parsed) return std::unexpected("invalid host:port");
        return std::pair{std::string(parsed->host), parsed->port};
    }

    inline auto clean_display_name(std::string_view raw) -> std::string {
        auto s = trim(raw);
        std::string out;
        out.reserve(std::min<std::size_t>(s.size(), 255u));
        auto cont = [](unsigned char b) noexcept { return (b & 0xC0u) == 0x80u; };
        for (std::size_t i = 0; i < s.size();) {
            auto c = static_cast<unsigned char>(s[i]);
            std::size_t len = 0;
            if (c < 0x80u) {
                if (c < 0x20u || c == 0x7fu) { ++i; continue; }
                len = 1u;
            } else if (c >= 0xC2u && c <= 0xDFu && i + 1u < s.size() && cont(static_cast<unsigned char>(s[i + 1u]))) {
                len = 2u;
            } else if (c >= 0xE0u && c <= 0xEFu && i + 2u < s.size()) {
                auto b1 = static_cast<unsigned char>(s[i + 1u]), b2 = static_cast<unsigned char>(s[i + 2u]);
                if (cont(b1) && cont(b2) && !(c == 0xE0u && b1 < 0xA0u) && !(c == 0xEDu && b1 >= 0xA0u)) len = 3u;
            } else if (c >= 0xF0u && c <= 0xF4u && i + 3u < s.size()) {
                auto b1 = static_cast<unsigned char>(s[i + 1u]), b2 = static_cast<unsigned char>(s[i + 2u]),
                     b3 = static_cast<unsigned char>(s[i + 3u]);
                if (cont(b1) && cont(b2) && cont(b3) && !(c == 0xF0u && b1 < 0x90u) && !(c == 0xF4u && b1 >= 0x90u)) len = 4u;
            }
            if (len == 0u) { ++i; continue; }
            if (out.size() + len > 255u) break;
            out.append(s.data() + i, len);
            i += len;
        }
        return out;
    }

    inline auto sanitize_tag(std::string_view raw, std::string_view fallback) -> std::string {
        std::string out;
        for (unsigned char c : raw) {
            if (std::isalnum(c) || c == '-' || c == '_') out.push_back(static_cast<char>(c));
            else if (c == ' ' || c == '.' || c == '+' || c == '/') out.push_back('-');
        }
        while (!out.empty() && out.front() == '-') out.erase(out.begin());
        while (!out.empty() && out.back() == '-') out.pop_back();
        if (out.empty()) out = std::string(fallback);
        if (out.size() > 64) out.resize(64);
        if (out == "direct" || out == "block") out += "-node";
        return out;
    }

    inline auto kdl_escape(std::string_view s) -> std::string {
        return kdl_quote_v2(s);
    }

    inline auto normalize_reality_pbk(std::string_view pbk) -> std::optional<std::string> {
        if (pbk.size() == 64 && std::ranges::all_of(pbk, [](char c) { return hex_val(c) >= 0; }))
            return lower_ascii(pbk);
        if (auto raw = base64_decode(pbk); raw && raw->size() == 32)
            return hex_encode({reinterpret_cast<std::uint8_t const*>(raw->data()), raw->size()});
        return std::nullopt;
    }

    inline auto decode_base64_32(std::string_view s) noexcept -> std::optional<std::array<std::uint8_t, 32>> {
        if (s.size() != 43 && s.size() != 44) return std::nullopt;
        if (s.size() == 44) {
            if (s.back() != '=') return std::nullopt;
            s.remove_suffix(1);
        }
        bool saw_std = false, saw_url = false;
        std::array<std::uint8_t, 32> out{};
        std::uint32_t acc = 0;
        int bits = 0;
        std::size_t idx = 0;
        for (char ch : s) {
            int val = -1;
            if (ch >= 'A' && ch <= 'Z') val = ch - 'A';
            else if (ch >= 'a' && ch <= 'z') val = ch - 'a' + 26;
            else if (ch >= '0' && ch <= '9') val = ch - '0' + 52;
            else if (ch == '+') { val = 62; saw_std = true; }
            else if (ch == '/') { val = 63; saw_std = true; }
            else if (ch == '-') { val = 62; saw_url = true; }
            else if (ch == '_') { val = 63; saw_url = true; }
            else return std::nullopt;
            if (saw_std && saw_url) return std::nullopt;
            acc = (acc << 6) | static_cast<std::uint32_t>(val);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                if (idx >= out.size()) return std::nullopt;
                out[idx++] = static_cast<std::uint8_t>((acc >> bits) & 0xffu);
            }
        }
        if (idx != out.size() || bits != 2 || (acc & 0x03u) != 0) return std::nullopt;
        return out;
    }

    inline auto equals_lower_ascii(std::string_view value, std::string_view lower) noexcept -> bool {
        if (value.size() != lower.size()) return false;
        for (std::size_t i = 0; i < value.size(); ++i)
            if (std::tolower(static_cast<unsigned char>(value[i])) != lower[i]) return false;
        return true;
    }

    inline auto normalize_sha256_pin(std::string_view pin) -> std::optional<std::string> {
        auto s = trim(pin);
        if (s.size() >= 7 && (equals_lower_ascii(s.substr(0, 7), "sha256:") || equals_lower_ascii(s.substr(0, 7), "sha256/")))
            s.remove_prefix(7);
        else if (s.size() >= 8 && equals_lower_ascii(s.substr(0, 8), "sha-256:"))
            s.remove_prefix(8);
        if (s.size() == 64 && std::ranges::all_of(s, [](char c) { return hex_val(c) >= 0; }))
            return lower_ascii(s);
        if (s.size() == 95) {
            std::string hex;
            hex.reserve(64);
            for (std::size_t i = 0; i < 32; ++i) {
                if (hex_val(s[i * 3]) < 0 || hex_val(s[i * 3 + 1]) < 0) return std::nullopt;
                if (i < 31 && s[i * 3 + 2] != ':') return std::nullopt;
                hex.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(s[i * 3]))));
                hex.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(s[i * 3 + 1]))));
            }
            return hex;
        }
        if (auto raw = decode_base64_32(s))
            return hex_encode(*raw);
        return std::nullopt;
    }

    inline auto normalize_sha256_pins(std::vector<std::string> const& raw, std::string_view tag,
                                      std::string_view kind) -> std::expected<std::vector<std::string>, std::string> {
        std::vector<std::string> out;
        out.reserve(std::min<std::size_t>(raw.size(), 16));
        for (auto const& item : raw) {
            auto norm = normalize_sha256_pin(item);
            if (!norm) return std::unexpected("invalid " + std::string(kind) + " pin on " + std::string(tag));
            if (!std::ranges::contains(out, *norm)) {
                if (out.size() >= 16)
                    return std::unexpected(std::string(kind) + " exceeds 16 pins on " + std::string(tag));
                out.push_back(std::move(*norm));
            }
        }
        return out;
    }

    struct YamlVal {
        enum class Kind { null_v, bool_v, int_v, str_v, arr_v, map_v } kind = Kind::null_v;
        bool bval = false;
        std::int64_t ival = 0;
        std::string sval;
        std::vector<YamlVal> arr;
        std::vector<std::pair<std::string, YamlVal>> map;

        [[nodiscard]] auto get(std::string_view key) const noexcept -> YamlVal const*;
        auto set(std::string key, YamlVal val) -> void;
        [[nodiscard]] auto as_str() const -> std::string;
        [[nodiscard]] auto as_int() const -> std::optional<std::int64_t>;
        [[nodiscard]] auto as_bool(bool def = false) const noexcept -> bool;
    };

    inline auto protocol_kdl_name(ProxyProtocol p) noexcept -> std::string_view {
        switch (p) {
        case ProxyProtocol::vless: return "vless";
        case ProxyProtocol::trojan: return "trojan";
        case ProxyProtocol::shadowsocks: return "shadowsocks";
        case ProxyProtocol::hysteria2: return "hysteria2";
        case ProxyProtocol::tuic: return "tuic";
        case ProxyProtocol::anytls: return "anytls";
        case ProxyProtocol::snell: return "snell";
        case ProxyProtocol::naive: return "naive";
        case ProxyProtocol::ssh: return "ssh";
        case ProxyProtocol::socks5: return "socks5";
        case ProxyProtocol::http_connect: return "http-connect";
        case ProxyProtocol::shadowtls: return "shadowtls";
        case ProxyProtocol::tor: return "tor";
        case ProxyProtocol::wireguard: return "wireguard";
        case ProxyProtocol::tailscale: return "tailscale";
        case ProxyProtocol::openvpn_client: return "openvpn-client";
        case ProxyProtocol::openconnect: return "openconnect";
        case ProxyProtocol::masque_client: return "masque-client";
        }
        return "vless";
    }

    inline auto is_endpoint_protocol(ProxyProtocol p) noexcept -> bool {
        return p == ProxyProtocol::wireguard || p == ProxyProtocol::tailscale ||
               p == ProxyProtocol::openvpn_client || p == ProxyProtocol::openconnect ||
               p == ProxyProtocol::masque_client;
    }

    inline auto is_domain_hostname(std::string_view host) noexcept -> bool {
        if (host.empty() || host.size() > 253 || platform::parse_ip_address(host)) return false;
        std::size_t start = 0;
        for (std::size_t i = 0; i <= host.size(); ++i) {
            if (i == host.size() || host[i] == '.') {
                if (i == start || i - start > 63 || host[start] == '-' || host[i - 1] == '-') return false;
                start = i + 1;
            } else {
                auto c = static_cast<unsigned char>(host[i]);
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'))
                    return false;
            }
        }
        return true;
    }

    inline auto json_escape(std::string_view s) -> std::string {
        return encoding::json_quote(s);
    }

    struct StagedSecret {
        std::string unique;
        std::string path;
        std::string content;
    };

    [[nodiscard]] auto stage_provider_secret(ConvertOptions const& opts,
        std::set<std::string> const& committed_secrets, std::set<std::string>& pending_secrets,
        std::vector<StagedSecret>& staged, std::string_view hint, std::string_view content)
        -> std::expected<std::string, std::string>;

    [[nodiscard]] auto commit_provider_secrets(ConvertOptions const& opts,
        std::set<std::string>& committed_secrets, std::vector<StagedSecret> const& staged,
        std::vector<std::string>* written_paths = nullptr)
        -> std::expected<void, std::string>;

    struct JsonVal {
        enum class Kind { null_v, bool_v, int_v, dbl_v, str_v, arr_v, obj_v } kind = Kind::null_v;
        bool bval = false;
        std::int64_t ival = 0;
        std::string sval;
        std::vector<JsonVal> arr;
        std::vector<std::pair<std::string, JsonVal>> obj;
        [[nodiscard]] auto get(std::string_view key) const noexcept -> JsonVal const* {
            if (kind != Kind::obj_v) return nullptr;
            for (auto const& [k, v] : obj) if (k == key) return &v;
            return nullptr;
        }
        [[nodiscard]] auto as_str() const -> std::string {
            if (kind == Kind::str_v) return sval;
            if (kind == Kind::int_v) return std::to_string(ival);
            return kind == Kind::bool_v ? (bval ? "true" : "false") : std::string{};
        }
        [[nodiscard]] auto as_int() const -> std::optional<std::int64_t> {
            if (kind == Kind::int_v) return ival;
            if (kind == Kind::str_v && !sval.empty()) {
                std::int64_t v = 0;
                auto [e, ec] = std::from_chars(sval.data(), sval.data() + sval.size(), v);
                if (ec == std::errc{} && e == sval.data() + sval.size()) return v;
            }
            return std::nullopt;
        }
        [[nodiscard]] auto as_bool(bool def = false) const noexcept -> bool {
            return kind == Kind::bool_v ? bval : (kind == Kind::int_v ? ival != 0 : def);
        }
    };

    using DetailSecretWriter = functional::copyable_function<std::expected<std::string, std::string>(
        std::string_view key_hint, std::string_view content)>;

    struct SingboxTargetRegistry {
        std::set<std::string> direct_aliases;
        std::set<std::string> declared_non_direct;
        std::unordered_map<std::string, std::string> raw_to_kdl_tag;
    };

    struct ResolvedSbTarget {
        bool is_direct = false;
        bool is_block = false;
        std::string kdl_tag;
        std::string raw_name;
    };

    inline auto resolve_sb_target(std::string_view raw, SingboxTargetRegistry const& reg) -> ResolvedSbTarget {
        std::string key(raw);
        if (reg.direct_aliases.contains(key))
            return {true, false, "direct", "direct"};
        if (reg.declared_non_direct.contains(key)) {
            auto it = reg.raw_to_kdl_tag.find(key);
            auto kdl = (it != reg.raw_to_kdl_tag.end() && !it->second.empty())
                ? it->second : sanitize_tag(clean_display_name(raw), {});
            return {false, false, std::move(kdl), std::move(key)};
        }
        if (raw == "direct") return {true, false, "direct", "direct"};
        if (raw == "block" || raw == "reject") return {false, true, "block", "block"};
        auto clean = clean_display_name(raw);
        auto ref = clean.empty() ? std::move(key) : std::move(clean);
        return {false, false, sanitize_tag(ref, {}), std::move(ref)};
    }

    inline auto assign_unique_tag(std::string base, std::set<std::string>& used) -> std::string {
        std::string cand = base;
        for (unsigned n = 2; !used.insert(cand).second; ++n) {
            auto suf = "-" + std::to_string(n);
            auto stem = base;
            if (stem.size() + suf.size() > 64u) stem.resize(64u - suf.size());
            cand = stem + suf;
        }
        return cand;
    }

    inline auto build_singbox_target_registry(JsonVal const& root, ParsedDocument& doc) -> SingboxTargetRegistry {
        SingboxTargetRegistry reg{};
        std::set<std::string> used_tags{"direct", "block"};
        std::vector<std::pair<std::string, std::string>> deferred;
        auto get_s = [](JsonVal const& ob, std::string_view k) -> std::string {
            auto const* v = ob.get(k);
            return v ? v->as_str() : std::string{};
        };
        auto register_non_direct = [&](std::string const& raw, std::string base) {
            if (raw.empty() || !reg.declared_non_direct.insert(raw).second || base.empty()) return;
            if (base == raw && used_tags.insert(base).second)
                reg.raw_to_kdl_tag.emplace(raw, std::move(base));
            else
                deferred.emplace_back(raw, std::move(base));
        };
        if (auto* obs = root.get("outbounds"); obs && obs->kind == JsonVal::Kind::arr_v) {
            for (auto const& ob : obs->arr) {
                if (ob.kind != JsonVal::Kind::obj_v) continue;
                auto type = lower_ascii(get_s(ob, "type"));
                auto* tv = ob.get("tag");
                if (!tv || tv->kind != JsonVal::Kind::str_v || tv->sval.empty()) continue;
                if (type == "direct") {
                    reg.direct_aliases.insert(tv->sval);
                    doc.direct_aliases.insert(tv->sval);
                } else if (type == "selector" || type == "urltest") {
                    auto clean = clean_display_name(tv->sval);
                    auto base = (clean == "direct" || clean == "block") ? (clean + "-group") : clean;
                    register_non_direct(tv->sval, std::move(base));
                } else {
                    register_non_direct(tv->sval, sanitize_tag(clean_display_name(tv->sval), {}));
                }
            }
        }
        if (auto* eps = root.get("endpoints"); eps && eps->kind == JsonVal::Kind::arr_v) {
            for (auto const& ep : eps->arr) {
                if (ep.kind != JsonVal::Kind::obj_v) continue;
                auto* tv = ep.get("tag");
                if (!tv || tv->kind != JsonVal::Kind::str_v || tv->sval.empty()) continue;
                register_non_direct(tv->sval, sanitize_tag(clean_display_name(tv->sval), {}));
            }
        }
        for (auto& [raw, base] : deferred)
            reg.raw_to_kdl_tag.emplace(raw, assign_unique_tag(std::move(base), used_tags));
        return reg;
    }

    [[nodiscard]] auto parse_duration_ms(std::string_view s) -> std::uint32_t;
    [[nodiscard]] auto validate_singbox_deprecated(JsonVal const& root) -> std::expected<void, std::string>;
    [[nodiscard]] auto sb_join_str_or_array(JsonVal const* val, char sep = '\n') -> std::string;
    [[nodiscard]] auto sb_append_pin_list(JsonVal const* val, std::vector<std::string>& out, std::string_view field)
        -> std::expected<void, std::string>;
    [[nodiscard]] auto parse_singbox_tls_block(JsonVal const& ob, ParsedProxy& p, bool allow_external_files = false)
        -> std::expected<void, std::string>;
    [[nodiscard]] auto parse_singbox_endpoint(JsonVal const& ep, SingboxTargetRegistry const& targets,
        bool allow_external_files = false, std::vector<std::string>* warnings = nullptr)
        -> std::expected<ParsedProxy, std::string>;
    [[nodiscard]] auto parse_singbox_dns_and_http(JsonVal const& root, ParsedDocument& doc,
        SingboxTargetRegistry const& targets, bool allow_external_files = false) -> std::expected<void, std::string>;
    [[nodiscard]] auto parse_singbox_route(JsonVal const& route, ParsedDocument& doc,
        SingboxTargetRegistry const& targets) -> std::expected<void, std::string>;
    auto emit_converted_routing_kdl(std::ostringstream& out, ParsedDocument& doc,
        std::set<std::string> const& valid_tags,
        std::unordered_map<std::string, std::string> const& name_to_tag,
        std::set<std::string> const& dns_server_tags,
        std::set<std::string> const& http_client_tags,
        std::string const& default_http_client,
        std::string const& def_out, bool def_block, bool allow_external_files = false) -> void;

    [[nodiscard]] auto parse_yaml_dom(std::string_view body) -> std::expected<YamlVal, std::string>;
    [[nodiscard]] auto parse_uri_list(std::string_view body, bool was_base64)
        -> std::expected<ParsedDocument, std::string>;
    [[nodiscard]] auto parse_clash_yaml(std::string_view body, bool allow_external_files = false)
        -> std::expected<ParsedDocument, std::string>;
    [[nodiscard]] auto parse_singbox_or_sip008(std::string_view body, ProviderFormat hint,
        bool allow_external_files = false) -> std::expected<ParsedDocument, std::string>;
    [[nodiscard]] auto looks_like_ovpn(std::string_view body) noexcept -> bool;
    [[nodiscard]] auto parse_ovpn_document(std::string_view body, bool allow_external_files = false)
        -> std::expected<ParsedDocument, std::string>;
    [[nodiscard]] auto emit_endpoint_kdl(ParsedProxy const& p, DetailSecretWriter& write_secret,
        std::string_view fallback_ca, std::string_view resolved_domain_resolver = {})
        -> std::expected<std::string, std::string>;
    [[nodiscard]] auto emit_outbound_kdl_with_resolver(ParsedProxy const& p, DetailSecretWriter& write_secret,
        std::string_view fallback_ca, std::string_view resolved_domain_resolver)
        -> std::expected<std::string, std::string>;
}
