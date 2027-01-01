module openvpn.ovpn_parser;
import std;
import crypto;

namespace openvpn {
    namespace {
        auto cleanse_string(std::string& s) noexcept -> void {
            if (!s.empty()) {
                crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(s.data()), s.size()));
                s.clear();
            }
        }

        auto take_secret(std::string& src) noexcept -> std::string {
            std::string dst;
            if (src.size() <= dst.capacity()) {
                dst.assign(src.data(), src.size());
                cleanse_string(src);
                return dst;
            }
            return std::move(src);
        }

        auto trim_ws(std::string_view s) noexcept -> std::string_view {
            while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) s.remove_prefix(1);
            while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) s.remove_suffix(1);
            return s;
        }

        auto to_lower_ascii(std::string_view s) -> std::string {
            std::string out(s);
            for (char& c : out) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            return out;
        }

        auto to_upper_ascii(std::string_view s) -> std::string {
            std::string out(s);
            for (char& c : out) if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
            return out;
        }

        auto parse_cipher(std::string_view raw) -> std::optional<Cipher> {
            auto name = to_upper_ascii(trim_ws(raw));
            if (name == "AES-256-GCM") return Cipher::aes_256_gcm;
            if (name == "AES-128-GCM") return Cipher::aes_128_gcm;
            if (name == "CHACHA20-POLY1305") return Cipher::chacha20_poly1305;
            return std::nullopt;
        }

        auto parse_u64(std::string_view s) noexcept -> std::optional<std::uint64_t> {
            std::uint64_t v = 0;
            auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
            if (ec != std::errc{} || end != s.data() + s.size()) return std::nullopt;
            return v;
        }

        auto parse_proto(std::string_view raw) -> std::optional<std::pair<Transport, std::string>> {
            auto low = to_lower_ascii(raw);
            if (low == "udp" || low == "udp4" || low == "udp6") return std::pair{Transport::udp, std::move(low)};
            if (low == "tcp" || low == "tcp4" || low == "tcp6" || low == "tcp-client" || low == "tcp4-client" ||
                low == "tcp6-client" || low == "tcp-server" || low == "tcp4-server" || low == "tcp6-server")
                return std::pair{Transport::tcp, std::move(low)};
            return std::nullopt;
        }

        auto parse_key_dir(std::string_view raw) noexcept -> std::optional<KeyDirection> {
            if (raw == "0") return KeyDirection::client_0;
            if (raw == "1") return KeyDirection::client_1;
            return std::nullopt;
        }

        auto tokenize_line(std::string_view line) -> std::expected<std::vector<std::string>, std::string> {
            std::vector<std::string> out;
            std::size_t i = 0;
            while (i < line.size()) {
                while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
                if (i >= line.size() || line[i] == '#' || line[i] == ';') break;
                std::string tok;
                if (line[i] == '"') {
                    ++i;
                    bool closed = false;
                    while (i < line.size()) {
                        if (line[i] == '\\' && i + 1 < line.size()) { tok.push_back(line[i + 1]); i += 2; }
                        else if (line[i] == '"') { ++i; closed = true; break; }
                        else tok.push_back(line[i++]);
                    }
                    if (!closed) return std::unexpected("unterminated double-quoted string in .ovpn");
                } else if (line[i] == '\'') {
                    ++i;
                    bool closed = false;
                    while (i < line.size()) {
                        if (line[i] == '\'') { ++i; closed = true; break; }
                        tok.push_back(line[i++]);
                    }
                    if (!closed) return std::unexpected("unterminated single-quoted string in .ovpn");
                } else {
                    while (i < line.size() && line[i] != ' ' && line[i] != '\t' && line[i] != '#' && line[i] != ';') {
                        if (line[i] == '\\' && i + 1 < line.size()) { tok.push_back(line[i + 1]); i += 2; }
                        else tok.push_back(line[i++]);
                    }
                }
                out.push_back(std::move(tok));
            }
            return out;
        }

        auto set_wrap_mode(OvpnConfig& cfg, OvpnTlsWrapMode mode) -> std::expected<void, std::string> {
            if (cfg.tls_wrap_mode != OvpnTlsWrapMode::none && cfg.tls_wrap_mode != mode)
                return std::unexpected("conflicting tls-auth / tls-crypt / tls-crypt-v2 directives in .ovpn");
            cfg.tls_wrap_mode = mode;
            return {};
        }

        auto match_inline_open_tag(std::string_view trimmed) -> std::optional<std::string> {
            if (trimmed.size() < 3 || trimmed.front() != '<' || trimmed.back() != '>' || trimmed[1] == '/') return std::nullopt;
            auto name = to_lower_ascii(trimmed.substr(1, trimmed.size() - 2));
            if (name == "ca" || name == "cert" || name == "key" || name == "tls-auth" ||
                name == "tls-crypt" || name == "tls-crypt-v2" || name == "auth-user-pass" || name == "peer-fingerprint")
                return name;
            return std::nullopt;
        }

        auto apply_inline_block(OvpnConfig& cfg, std::string_view tag, std::string& content) -> std::expected<void, std::string> {
            if (tag != "peer-fingerprint" && tag != "auth-user-pass" && trim_ws(content).empty())
                return std::unexpected("empty inline <" + std::string(tag) + "> block");
            if (tag == "ca") cfg.inline_ca = std::move(content);
            else if (tag == "cert") cfg.inline_cert = std::move(content);
            else if (tag == "key") { cleanse_string(cfg.inline_key); cfg.inline_key = take_secret(content); }
            else if (tag == "tls-auth") {
                if (auto ok = set_wrap_mode(cfg, OvpnTlsWrapMode::tls_auth); !ok) return ok;
                cleanse_string(cfg.inline_tls_auth);
                cfg.inline_tls_auth = take_secret(content);
            } else if (tag == "tls-crypt") {
                if (auto ok = set_wrap_mode(cfg, OvpnTlsWrapMode::tls_crypt); !ok) return ok;
                cleanse_string(cfg.inline_tls_crypt);
                cfg.inline_tls_crypt = take_secret(content);
            } else if (tag == "tls-crypt-v2") {
                if (auto ok = set_wrap_mode(cfg, OvpnTlsWrapMode::tls_crypt_v2); !ok) return ok;
                cleanse_string(cfg.inline_tls_crypt_v2);
                cfg.inline_tls_crypt_v2 = take_secret(content);
            } else if (tag == "auth-user-pass") {
                cfg.auth_user_pass = true;
                std::vector<std::string> lines;
                for (std::size_t pos = 0; pos < content.size();) {
                    auto nl = content.find('\n', pos);
                    auto raw_ln = nl == std::string::npos ? std::string_view(content).substr(pos)
                                                          : std::string_view(content).substr(pos, nl - pos);
                    pos = nl == std::string::npos ? content.size() : nl + 1;
                    lines.emplace_back(trim_ws(raw_ln));
                }
                while (!lines.empty() && lines.back().empty()) lines.pop_back();
                if (lines.size() < 2 || lines[0].empty() || lines[1].empty()) {
                    for (auto& l : lines) cleanse_string(l);
                    cleanse_string(content);
                    return std::unexpected("inline <auth-user-pass> block requires both non-empty username and password");
                }
                cfg.inline_username = std::move(lines[0]);
                cleanse_string(cfg.inline_password);
                cfg.inline_password = take_secret(lines[1]);
                for (std::size_t i = 2; i < lines.size(); ++i) cleanse_string(lines[i]);
                cleanse_string(content);
            } else if (tag == "peer-fingerprint") {
                for (std::size_t pos = 0; pos < content.size();) {
                    auto nl = content.find('\n', pos);
                    auto ln = trim_ws(nl == std::string::npos ? std::string_view(content).substr(pos)
                                                              : std::string_view(content).substr(pos, nl - pos));
                    pos = nl == std::string::npos ? content.size() : nl + 1;
                    if (!ln.empty() && ln.front() != '#' && ln.front() != ';') cfg.peer_fingerprints.emplace_back(ln);
                }
            }
            return {};
        }

        auto move_fields(OvpnConfig& dst, OvpnConfig& src) noexcept -> void {
            dst.client_mode = src.client_mode; dst.remotes = std::move(src.remotes); dst.remote_random = src.remote_random;
            dst.proto = src.proto; dst.proto_raw = std::move(src.proto_raw); dst.dev = std::move(src.dev);
            dst.cipher = src.cipher; dst.data_ciphers = std::move(src.data_ciphers); dst.auth = std::move(src.auth);
            dst.key_direction = src.key_direction; dst.auth_user_pass = src.auth_user_pass; dst.auth_nocache = src.auth_nocache;
            dst.auth_user_pass_file = std::move(src.auth_user_pass_file); dst.inline_username = std::move(src.inline_username);
            dst.inline_password = take_secret(src.inline_password); dst.tun_mtu = src.tun_mtu; dst.mssfix = src.mssfix;
            dst.mssfix_fixed = src.mssfix_fixed; dst.ping_s = src.ping_s; dst.ping_restart_s = src.ping_restart_s;
            dst.reneg_sec = src.reneg_sec; dst.reneg_bytes = src.reneg_bytes; dst.reneg_pkts = src.reneg_pkts;
            dst.explicit_exit_notify = src.explicit_exit_notify; dst.route_nopull = src.route_nopull;
            dst.pull_filters = std::move(src.pull_filters); dst.tls_wrap_mode = src.tls_wrap_mode;
            dst.tls_wrap_file = std::move(src.tls_wrap_file); dst.ca_file = std::move(src.ca_file);
            dst.cert_file = std::move(src.cert_file); dst.key_file = std::move(src.key_file);
            dst.inline_ca = std::move(src.inline_ca); dst.inline_cert = std::move(src.inline_cert);
            dst.inline_key = take_secret(src.inline_key); dst.inline_tls_auth = take_secret(src.inline_tls_auth);
            dst.inline_tls_crypt = take_secret(src.inline_tls_crypt); dst.inline_tls_crypt_v2 = take_secret(src.inline_tls_crypt_v2);
            dst.verify_x509_name = std::move(src.verify_x509_name); dst.verify_x509_type = std::move(src.verify_x509_type);
            dst.peer_fingerprints = std::move(src.peer_fingerprints); dst.warnings = std::move(src.warnings);
        }
    }

    OvpnConfig::~OvpnConfig() {
        cleanse_string(inline_password);
        cleanse_string(inline_key);
        cleanse_string(inline_tls_auth);
        cleanse_string(inline_tls_crypt);
        cleanse_string(inline_tls_crypt_v2);
    }

    OvpnConfig::OvpnConfig(OvpnConfig&& other) noexcept { move_fields(*this, other); }

    auto OvpnConfig::operator=(OvpnConfig&& other) noexcept -> OvpnConfig& {
        if (this != &other) {
            cleanse_string(inline_password);
            cleanse_string(inline_key);
            cleanse_string(inline_tls_auth);
            cleanse_string(inline_tls_crypt);
            cleanse_string(inline_tls_crypt_v2);
            move_fields(*this, other);
        }
        return *this;
    }

    auto OvpnConfig::effective_data_ciphers() const -> std::vector<Cipher> {
        if (!data_ciphers.empty()) return data_ciphers;
        if (cipher) return {*cipher};
        return {Cipher::aes_256_gcm, Cipher::aes_128_gcm, Cipher::chacha20_poly1305};
    }

    auto parse_ovpn(std::string_view text) -> std::expected<OvpnConfig, std::string> {
        OvpnConfig cfg;
        std::optional<std::string> legacy_cipher;
        bool data_ciphers_seen = false;
        bool need_inline_ca = false, need_inline_cert = false, need_inline_key = false;
        bool need_inline_tls_auth = false, need_inline_tls_crypt = false, need_inline_tls_crypt_v2 = false;
        bool need_inline_auth_user_pass = false;
        auto check_ext_path = [](std::string_view dir, std::string_view tok) -> std::expected<void, std::string> {
            if (tok.empty() || tok.find('\0') != std::string_view::npos)
                return std::unexpected("invalid empty or NUL path in .ovpn " + std::string(dir));
            return {};
        };
        std::string active_tag, block_buf;
        struct BlockWipe { std::string& b; ~BlockWipe() { cleanse_string(b); } } bw{block_buf};

        for (std::size_t pos = 0; pos < text.size();) {
            auto nl = text.find('\n', pos);
            auto raw_line = (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
            pos = (nl == std::string_view::npos) ? text.size() : nl + 1;
            if (!raw_line.empty() && raw_line.back() == '\r') raw_line.remove_suffix(1);
            auto trimmed = trim_ws(raw_line);

            if (!active_tag.empty()) {
                if (to_lower_ascii(trimmed) == "</" + active_tag + ">") {
                    if (auto ok = apply_inline_block(cfg, active_tag, block_buf); !ok) return std::unexpected(ok.error());
                    cleanse_string(block_buf);
                    active_tag.clear();
                } else {
                    block_buf.append(raw_line.data(), raw_line.size());
                    block_buf.push_back('\n');
                }
                continue;
            }
            if (trimmed.empty() || trimmed.front() == '#' || trimmed.front() == ';') continue;
            if (auto tag = match_inline_open_tag(trimmed)) { active_tag = std::move(*tag); block_buf.clear(); continue; }

            auto toks = tokenize_line(trimmed);
            if (!toks) return std::unexpected(toks.error());
            if (toks->empty()) continue;
            auto const dir = to_lower_ascii((*toks)[0]);
            auto const& t = *toks;

            if (dir == "client") {
                cfg.client_mode = true;
            } else if (dir == "remote") {
                if (t.size() < 2) return std::unexpected(".ovpn remote directive requires host");
                OvpnRemote r{.host = t[1]};
                if (t.size() >= 3) {
                    auto p = parse_u64(t[2]);
                    if (!p || *p == 0 || *p > 65535) return std::unexpected("invalid port in .ovpn remote");
                    r.port = static_cast<std::uint16_t>(*p);
                }
                if (t.size() >= 4) {
                    auto pr = parse_proto(t[3]);
                    if (!pr) return std::unexpected("invalid proto in .ovpn remote: " + t[3]);
                    r.transport = pr->first;
                    r.proto_raw = std::move(pr->second);
                }
                cfg.remotes.push_back(std::move(r));
            } else if (dir == "remote-random") {
                cfg.remote_random = true;
            } else if (dir == "proto") {
                if (t.size() < 2) return std::unexpected(".ovpn proto requires value");
                auto pr = parse_proto(t[1]);
                if (!pr) return std::unexpected("unsupported .ovpn proto: " + t[1]);
                cfg.proto = pr->first; cfg.proto_raw = std::move(pr->second);
            } else if (dir == "dev" || dir == "dev-type") {
                if (t.size() < 2) return std::unexpected(".ovpn dev requires value");
                auto dlow = to_lower_ascii(t[1]);
                if (dlow == "tap" || dlow.starts_with("tap"))
                    return std::unexpected("unsupported legacy OpenVPN L2 tap device; only L3 tun is supported");
                if (dlow != "tun" && !dlow.starts_with("tun") && !dlow.starts_with("utun"))
                    return std::unexpected("unsupported .ovpn dev value: " + t[1]);
                cfg.dev = t[1];
            } else if (dir == "cipher" || dir == "data-ciphers-fallback") {
                if (t.size() < 2) return std::unexpected(".ovpn cipher requires value");
                if (auto c = parse_cipher(t[1])) { cfg.cipher = *c; legacy_cipher.reset(); }
                else legacy_cipher = t[1];
            } else if (dir == "data-ciphers" || dir == "ncp-ciphers") {
                if (t.size() < 2) return std::unexpected(".ovpn data-ciphers requires value");
                data_ciphers_seen = true;
                cfg.data_ciphers.clear();
                std::string_view list = t[1];
                for (std::size_t cpos = 0; cpos < list.size();) {
                    auto col = list.find(':', cpos);
                    auto item = trim_ws(col == std::string_view::npos ? list.substr(cpos) : list.substr(cpos, col - cpos));
                    cpos = col == std::string_view::npos ? list.size() : col + 1;
                    if (item.empty()) continue;
                    if (auto c = parse_cipher(item)) {
                        if (!std::ranges::contains(cfg.data_ciphers, *c)) cfg.data_ciphers.push_back(*c);
                    } else {
                        cfg.warnings.push_back("ignored unsupported legacy cipher in data-ciphers: " + std::string(item));
                    }
                }
                if (cfg.data_ciphers.empty())
                    return std::unexpected("no supported AEAD ciphers in .ovpn data-ciphers (legacy CBC is unsupported)");
            } else if (dir == "comp-lzo") {
                if (t.size() >= 2 && to_lower_ascii(t[1]) == "no") cfg.warnings.push_back("ignored disabled comp-lzo no directive");
                else return std::unexpected("unsupported legacy OpenVPN compression directive 'comp-lzo'");
            } else if (dir == "compress") {
                if (t.size() == 1 || to_lower_ascii(t[1]) == "stub" || to_lower_ascii(t[1]) == "stub-v2")
                    cfg.warnings.push_back("ignored OpenVPN stub compression directive");
                else return std::unexpected("unsupported legacy OpenVPN compression directive 'compress " + t[1] + "'");
            } else if (dir == "secret") {
                return std::unexpected("unsupported legacy OpenVPN static-key 'secret' mode");
            } else if (dir == "auth") {
                if (t.size() < 2) return std::unexpected(".ovpn auth requires value");
                cfg.auth = to_upper_ascii(t[1]);
            } else if (dir == "key-direction") {
                if (t.size() < 2) return std::unexpected(".ovpn key-direction requires 0 or 1");
                auto kd = parse_key_dir(t[1]);
                if (!kd) return std::unexpected("invalid .ovpn key-direction (expected 0 or 1)");
                cfg.key_direction = *kd;
            } else if (dir == "auth-user-pass") {
                cfg.auth_user_pass = true;
                if (t.size() >= 2) {
                    if (t[1] == "[inline]") need_inline_auth_user_pass = true;
                    else {
                        if (auto ok = check_ext_path(dir, t[1]); !ok) return std::unexpected(ok.error());
                        cfg.auth_user_pass_file = t[1];
                        cfg.warnings.push_back("external file directive 'auth-user-pass' requires explicit local allow-external-files opt-in");
                    }
                }
            } else if (dir == "auth-nocache") {
                cfg.auth_nocache = true;
            } else if (dir == "tun-mtu") {
                if (t.size() < 2) return std::unexpected(".ovpn tun-mtu requires value");
                auto v = parse_u64(t[1]);
                if (!v || *v < 576 || *v > 9000) return std::unexpected("invalid .ovpn tun-mtu");
                cfg.tun_mtu = static_cast<std::uint16_t>(*v);
            } else if (dir == "mssfix") {
                if (t.size() == 1) cfg.mssfix = 1450;
                else {
                    auto v = parse_u64(t[1]);
                    if (!v || *v > 9000) return std::unexpected("invalid .ovpn mssfix");
                    cfg.mssfix = static_cast<std::uint16_t>(*v);
                    if (t.size() >= 3 && to_lower_ascii(t[2]) == "fixed") cfg.mssfix_fixed = true;
                }
            } else if (dir == "keepalive") {
                if (t.size() < 3) return std::unexpected(".ovpn keepalive requires interval and timeout");
                auto iv = parse_u64(t[1]), to = parse_u64(t[2]);
                if (!iv || !to || *iv > 65535 || *to > 86400) return std::unexpected("invalid .ovpn keepalive");
                cfg.ping_s = static_cast<std::uint16_t>(*iv);
                cfg.ping_restart_s = static_cast<std::uint32_t>(*to);
            } else if (dir == "ping" || dir == "ping-restart") {
                if (t.size() < 2) return std::unexpected(".ovpn " + dir + " requires value");
                auto v = parse_u64(t[1]);
                if (!v || *v > (dir == "ping" ? 65535u : 86400u)) return std::unexpected("invalid .ovpn " + dir);
                if (dir == "ping") cfg.ping_s = static_cast<std::uint16_t>(*v);
                else cfg.ping_restart_s = static_cast<std::uint32_t>(*v);
            } else if (dir == "reneg-sec") {
                if (t.size() < 2) return std::unexpected(".ovpn reneg-sec requires value");
                auto v = parse_u64(t[1]);
                if (!v || *v > 0xffffffffull) return std::unexpected("invalid .ovpn reneg-sec");
                cfg.reneg_sec = static_cast<std::uint32_t>(*v);
            } else if (dir == "reneg-bytes" || dir == "reneg-pkts") {
                if (t.size() < 2) return std::unexpected(".ovpn " + dir + " requires value");
                auto v = parse_u64(t[1]);
                if (!v) return std::unexpected("invalid .ovpn " + dir);
                (dir == "reneg-bytes" ? cfg.reneg_bytes : cfg.reneg_pkts) = *v;
            } else if (dir == "explicit-exit-notify") {
                std::uint16_t n = 1;
                if (t.size() >= 2) {
                    auto v = parse_u64(t[1]);
                    if (!v || *v > 65535) return std::unexpected("invalid .ovpn explicit-exit-notify");
                    n = static_cast<std::uint16_t>(*v);
                }
                cfg.explicit_exit_notify = n;
            } else if (dir == "route-nopull") {
                cfg.route_nopull = true;
            } else if (dir == "pull-filter") {
                if (t.size() < 3) return std::unexpected(".ovpn pull-filter requires action and text");
                auto act = to_lower_ascii(t[1]);
                PullFilterAction action{};
                if (act == "accept") action = PullFilterAction::accept;
                else if (act == "ignore") action = PullFilterAction::ignore;
                else if (act == "reject") action = PullFilterAction::reject;
                else return std::unexpected("invalid .ovpn pull-filter action: " + t[1]);
                if (t[2].empty()) return std::unexpected(".ovpn pull-filter requires non-empty prefix");
                cfg.pull_filters.push_back(PullFilter{.action = action, .prefix = t[2]});
            } else if (dir == "tls-auth") {
                if (t.size() < 2) return std::unexpected(".ovpn tls-auth requires key path");
                if (auto ok = set_wrap_mode(cfg, OvpnTlsWrapMode::tls_auth); !ok) return std::unexpected(ok.error());
                if (t[1] == "[inline]") need_inline_tls_auth = true;
                else {
                    if (auto ok = check_ext_path(dir, t[1]); !ok) return std::unexpected(ok.error());
                    cfg.tls_wrap_file = t[1];
                    cfg.warnings.push_back("external file directive 'tls-auth' requires explicit local allow-external-files opt-in");
                }
                if (t.size() >= 3) {
                    auto kd = parse_key_dir(t[2]);
                    if (!kd) return std::unexpected("invalid key direction in .ovpn tls-auth");
                    cfg.key_direction = *kd;
                }
            } else if (dir == "tls-crypt" || dir == "tls-crypt-v2") {
                if (t.size() < 2) return std::unexpected(".ovpn " + dir + " requires key path");
                auto mode = (dir == "tls-crypt") ? OvpnTlsWrapMode::tls_crypt : OvpnTlsWrapMode::tls_crypt_v2;
                if (auto ok = set_wrap_mode(cfg, mode); !ok) return std::unexpected(ok.error());
                if (t[1] == "[inline]") (dir == "tls-crypt" ? need_inline_tls_crypt : need_inline_tls_crypt_v2) = true;
                else {
                    if (auto ok = check_ext_path(dir, t[1]); !ok) return std::unexpected(ok.error());
                    cfg.tls_wrap_file = t[1];
                    cfg.warnings.push_back("external file directive '" + dir + "' requires explicit local allow-external-files opt-in");
                }
            } else if (dir == "ca" || dir == "cert" || dir == "key") {
                if (t.size() < 2) return std::unexpected(".ovpn " + dir + " requires file path or [inline]");
                if (t[1] == "[inline]") {
                    (dir == "ca" ? need_inline_ca : (dir == "cert" ? need_inline_cert : need_inline_key)) = true;
                } else {
                    if (auto ok = check_ext_path(dir, t[1]); !ok) return std::unexpected(ok.error());
                    (dir == "ca" ? cfg.ca_file : (dir == "cert" ? cfg.cert_file : cfg.key_file)) = t[1];
                    cfg.warnings.push_back("external file directive '" + dir + "' requires explicit local allow-external-files opt-in");
                }
            } else if (dir == "verify-x509-name") {
                if (t.size() < 2 || t.size() > 3) return std::unexpected(".ovpn verify-x509-name requires name [type]");
                if (t[1].empty() || t[1].find('\0') != std::string::npos)
                    return std::unexpected("invalid empty or NUL value in .ovpn verify-x509-name");
                auto mode = t.size() >= 3 ? to_lower_ascii(t[2]) : std::string("subject");
                if (mode != "subject" && mode != "name" && mode != "name-prefix")
                    return std::unexpected("unsupported .ovpn verify-x509-name match type: " + t[2]);
                cfg.verify_x509_name = t[1];
                cfg.verify_x509_type = std::move(mode);
            } else if (dir == "peer-fingerprint") {
                if (t.size() < 2) return std::unexpected(".ovpn peer-fingerprint requires fingerprint");
                cfg.peer_fingerprints.push_back(t[1]);
            }
        }

        if (!active_tag.empty()) return std::unexpected("unclosed inline block <" + active_tag + "> in .ovpn");
        if (need_inline_ca && cfg.inline_ca.empty()) return std::unexpected(".ovpn ca [inline] missing <ca> block");
        if (need_inline_cert && cfg.inline_cert.empty()) return std::unexpected(".ovpn cert [inline] missing <cert> block");
        if (need_inline_key && cfg.inline_key.empty()) return std::unexpected(".ovpn key [inline] missing <key> block");
        if (need_inline_tls_auth && cfg.inline_tls_auth.empty()) return std::unexpected(".ovpn tls-auth [inline] missing <tls-auth> block");
        if (need_inline_tls_crypt && cfg.inline_tls_crypt.empty()) return std::unexpected(".ovpn tls-crypt [inline] missing <tls-crypt> block");
        if (need_inline_tls_crypt_v2 && cfg.inline_tls_crypt_v2.empty()) return std::unexpected(".ovpn tls-crypt-v2 [inline] missing <tls-crypt-v2> block");
        if (need_inline_auth_user_pass && (cfg.inline_username.empty() || cfg.inline_password.empty()))
            return std::unexpected(".ovpn auth-user-pass [inline] missing complete <auth-user-pass> block (requires username and password)");
        if (legacy_cipher.has_value()) {
            if (!data_ciphers_seen || cfg.data_ciphers.empty()) {
                return std::unexpected("unsupported legacy OpenVPN cipher '" + *legacy_cipher +
                                       "'; only AEAD ciphers (AES-256-GCM, AES-128-GCM, CHACHA20-POLY1305) are supported");
            }
            cfg.warnings.push_back("ignored legacy cipher '" + *legacy_cipher + "' because AEAD data-ciphers are configured");
        }
        return cfg;
    }
}
