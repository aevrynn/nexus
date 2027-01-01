module desktop.tun_helper_protocol;

import std;

namespace desktop {
    namespace {
        auto escape_kdl_quoted(std::string_view raw) -> std::string {
            std::string out;
            out.reserve(raw.size() + 8);
            for (unsigned char c : raw) {
                switch (c) {
                case '\\': out += "\\\\"; break;
                case '"': out += "\\\""; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default: out.push_back(static_cast<char>(c)); break;
                }
            }
            return out;
        }

        auto utf8_to_fs_path(std::string_view sv) -> std::filesystem::path {
            std::u8string u8(reinterpret_cast<char8_t const*>(sv.data()), sv.size());
            return std::filesystem::path(u8);
        }

        auto fs_path_to_utf8(std::filesystem::path const& p) -> std::string {
            auto u8 = p.u8string();
            return std::string(reinterpret_cast<char const*>(u8.data()), u8.size());
        }

        auto is_kdl_ident_char(unsigned char c) noexcept -> bool {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '-' || c == '_';
        }

        auto is_forbidden_elevated_block(std::string_view id) noexcept -> bool {
            return id == "services" || id == "certificate-providers" || id == "proxy-providers" ||
                   id == "acme" || id == "derp-server" || id == "listener-users" || id == "control-http";
        }

        auto is_secret_file_key(std::string_view k) noexcept -> bool {
            return k == "bearer-token-file" || k == "password-file" || k == "key-file" ||
                   k == "private-key-file" || k == "static-key-file" || k == "uuid-file" ||
                   k == "token-secret-file" || k == "cookie-file" || k == "preshared-key-file" ||
                   k == "auth-key-file" || k == "mldsa65-seed-file" || k == "signing-key-file" ||
                   k == "salamander-password-file" || k == "identity-key-file" ||
                   k == "user-key-file" || k == "psk-file" ||
                   k == "private-key-passphrase-file";
        }

        auto is_filesystem_path_key(std::string_view k, std::vector<std::string> const& block_stack) noexcept -> bool {
            if (is_secret_file_key(k)) return true;
            if (k.ends_with("-file") || k.ends_with("-dir") || k.ends_with("-directory") ||
                k.ends_with("-root") || k.ends_with("-socket") || k == "unix-path" ||
                k == "directory" || k == "socket" || k == "file" ||
                k == "protect-path" || k == "netns") {
                return true;
            }
            if (k == "path" && std::ranges::any_of(block_stack, [](std::string_view b) {
                    return b == "log" || b == "rule-set" || b == "rulesets" || b == "rule-sets" || b == "state";
                })) {
                return true;
            }
            return false;
        }

        auto check_contained_under_root(
            std::filesystem::path const& cand,
            std::filesystem::path const& norm_root,
            std::filesystem::path const& canon_root,
            bool require_existing_regular,
            std::filesystem::path& out_verified) -> std::expected<bool, std::string> {
            if (!cand.is_absolute()) return false;
            auto const norm = cand.lexically_normal();
            auto extract_rel = [&](std::filesystem::path const& base) -> std::filesystem::path {
                if (base.empty()) return {};
                auto r = norm.lexically_relative(base);
                if (r.empty() || r == "." || *r.begin() == "..") return {};
                for (auto const& comp : r) {
                    if (comp == ".." || comp == ".") return {};
                }
                return r;
            };
            auto rel = extract_rel(canon_root);
            if (rel.empty()) rel = extract_rel(norm_root);
            if (rel.empty()) return false;
            std::filesystem::path cur = canon_root;
            std::error_code ec;
            for (auto const& comp : rel) {
                cur /= comp;
                auto const st = std::filesystem::symlink_status(cur, ec);
                if (ec) {
                    if (ec == std::errc::no_such_file_or_directory) {
                        if (require_existing_regular) return false;
                        out_verified = cur;
                        return true;
                    }
                    return std::unexpected("failed to inspect referenced path");
                }
                if (std::filesystem::is_symlink(st)) {
                    return std::unexpected("referenced path contains a symlink");
                }
            }
            if (require_existing_regular) {
                auto const final_st = std::filesystem::symlink_status(cur, ec);
                if (ec || !std::filesystem::is_regular_file(final_st)) return false;
            }
            out_verified = std::move(cur);
            return true;
        }

        auto is_allowed_non_secret_path(
            std::string_view decoded,
            std::string_view key,
            std::filesystem::path const& norm_workdir,
            std::filesystem::path const& canon_workdir) -> std::expected<bool, std::string> {
            if (decoded == "/dev/null" || decoded.starts_with(R"(\\.\pipe\nexus-)")) return true;
            if (key == "ca-file" && (decoded.starts_with("/etc/ssl/") || decoded.starts_with("/etc/pki/") ||
                decoded.starts_with("/System/Library/Keychains/"))) {
                return true;
            }
            auto const cand = utf8_to_fs_path(decoded);
            if (!cand.is_absolute()) {
                if (cand.has_root_name() || cand.has_root_directory() ||
                    decoded.starts_with('/') || decoded.starts_with('\\')) {
                    return false;
                }
                for (auto const& comp : cand) {
                    if (comp == "..") return std::unexpected("relative path traversal in elevated TUN config");
                }
                if (canon_workdir.empty()) return false;
                std::filesystem::path verified;
                auto inside = check_contained_under_root(norm_workdir / cand, norm_workdir, canon_workdir, false, verified);
                if (!inside) return std::unexpected(inside.error());
                return *inside;
            }
            if (canon_workdir.empty()) return false;
            std::filesystem::path verified;
            auto inside = check_contained_under_root(cand, norm_workdir, canon_workdir, false, verified);
            if (!inside) return std::unexpected(inside.error());
            if (*inside) return true;
            // Allow sibling user-pinned Cache/Logs Nexus directories ONLY under the same
            // owner Library / LocalAppData tree, validated component-by-component against symlinks.
            if (key == "cache-dir" || key == "log-file" || key == "path") {
                std::vector<std::filesystem::path> sibling_roots;
                auto const wd_utf8 = fs_path_to_utf8(canon_workdir);
                if (auto pos = wd_utf8.find("/Library/Application Support/"); pos != std::string::npos) {
                    auto const lib_base = wd_utf8.substr(0, pos) + "/Library/";
                    sibling_roots.push_back(utf8_to_fs_path(lib_base + "Caches/Nexus"));
                    sibling_roots.push_back(utf8_to_fs_path(lib_base + "Caches/NexusDesktop"));
                    sibling_roots.push_back(utf8_to_fs_path(lib_base + "Logs/Nexus"));
                    sibling_roots.push_back(utf8_to_fs_path(lib_base + "Logs/NexusDesktop"));
                }
                if (auto pos = wd_utf8.find("\\AppData\\Local\\"); pos != std::string::npos) {
                    auto const local_base = wd_utf8.substr(0, pos) + "\\AppData\\Local\\";
                    sibling_roots.push_back(utf8_to_fs_path(local_base + "Nexus"));
                    sibling_roots.push_back(utf8_to_fs_path(local_base + "NexusDesktop"));
                }
                for (auto const& sr : sibling_roots) {
                    std::error_code ec;
                    auto const sr_norm = sr.lexically_normal();
                    auto sr_canon = sr_norm;
                    auto const sr_st = std::filesystem::symlink_status(sr_norm, ec);
                    if (!ec && std::filesystem::is_symlink(sr_st)) continue;
                    if (!ec && std::filesystem::exists(sr_st)) {
                        auto c = std::filesystem::canonical(sr_norm, ec);
                        if (ec) continue;
                        sr_canon = std::move(c);
                    }
                    std::filesystem::path sib_verified;
                    auto ok = check_contained_under_root(cand, sr_norm, sr_canon, false, sib_verified);
                    if (!ok) return std::unexpected(ok.error());
                    if (*ok) return true;
                }
            }
            return false;
        }
    }

    auto rewrite_kdl_secret_paths(
        std::string_view kdl_text,
        std::filesystem::path const& secrets_root,
        StageSecretCallback const& stage_secret,
        std::filesystem::path const& allowed_workdir) -> std::expected<StagedKdlSecretsResult, std::string> {
        if (!stage_secret) return std::unexpected("missing secret staging callback");

        std::filesystem::path norm_root;
        std::filesystem::path canon_root;
        bool has_secrets_root = false;
        if (!secrets_root.empty()) {
            norm_root = secrets_root.lexically_normal();
            std::error_code ec;
            auto const root_st = std::filesystem::symlink_status(secrets_root, ec);
            if (ec != std::errc::no_such_file_or_directory && std::filesystem::exists(root_st)) {
                if (ec || std::filesystem::is_symlink(root_st) || !std::filesystem::is_directory(root_st)) {
                    return std::unexpected("secrets directory must be a non-symlink directory");
                }
                canon_root = std::filesystem::canonical(secrets_root, ec);
                if (ec || canon_root.empty()) return std::unexpected("failed to canonicalize secrets directory");
                has_secrets_root = true;
            }
        }

        std::filesystem::path norm_workdir;
        std::filesystem::path canon_workdir;
        auto const eff_workdir = !allowed_workdir.empty() ? allowed_workdir
            : (secrets_root.empty() ? std::filesystem::path{} : secrets_root.parent_path());
        if (!eff_workdir.empty()) {
            norm_workdir = eff_workdir.lexically_normal();
            std::error_code ec;
            auto const wd_st = std::filesystem::symlink_status(eff_workdir, ec);
            if (!ec && !std::filesystem::is_symlink(wd_st) && std::filesystem::is_directory(wd_st)) {
                canon_workdir = std::filesystem::canonical(eff_workdir, ec);
            }
        }

        std::string out;
        out.reserve(kdl_text.size() + 256);
        std::vector<std::pair<std::string, std::string>> staged_cache;
        std::size_t staged_count = 0;
        std::vector<std::string> block_stack;
        std::string node_name;
        std::string prop_key;

        auto skip_ws_and_comments = [&](std::size_t pos) -> std::size_t {
            while (pos < kdl_text.size()) {
                if (kdl_text[pos] == ' ' || kdl_text[pos] == '\t') { ++pos; continue; }
                if (pos + 1 < kdl_text.size() && kdl_text[pos] == '/' && kdl_text[pos + 1] == '*') {
                    pos += 2; int depth = 1;
                    while (pos + 1 < kdl_text.size() && depth > 0) {
                        if (kdl_text[pos] == '/' && kdl_text[pos + 1] == '*') { ++depth; pos += 2; }
                        else if (kdl_text[pos] == '*' && kdl_text[pos + 1] == '/') { --depth; pos += 2; }
                        else ++pos;
                    }
                    if (depth > 0) return kdl_text.size();
                    continue;
                }
                break;
            }
            return pos;
        };

        for (std::size_t i = 0; i < kdl_text.size();) {
            if (i + 1 < kdl_text.size() && kdl_text[i] == '/' && kdl_text[i + 1] == '/') {
                auto nl = kdl_text.find_first_of("\n\r\v\f", i);
                std::size_t end = nl == std::string_view::npos ? kdl_text.size() : nl + 1;
                out.append(kdl_text.substr(i, end - i));
                i = end;
                node_name.clear();
                prop_key.clear();
                continue;
            }
            if (i + 1 < kdl_text.size() && kdl_text[i] == '/' && kdl_text[i + 1] == '*') {
                std::size_t start = i;
                i += 2;
                int depth = 1;
                while (i + 1 < kdl_text.size() && depth > 0) {
                    if (kdl_text[i] == '/' && kdl_text[i + 1] == '*') { ++depth; i += 2; }
                    else if (kdl_text[i] == '*' && kdl_text[i + 1] == '/') { --depth; i += 2; }
                    else ++i;
                }
                if (depth > 0) i = kdl_text.size();
                out.append(kdl_text.substr(start, i - start));
                continue;
            }
            char const ch = kdl_text[i];
            if (ch == '\\') {
                return std::unexpected("KDL line continuations are not permitted in elevated TUN config");
            }
            if (static_cast<unsigned char>(ch) >= 0x80) {
                return std::unexpected("non-ASCII unquoted token is not permitted in elevated TUN config");
            }
            // Reject KDL raw string literals (#"..."# / r#"..."# / r"...") in elevated configs.
            if (ch == '#' && i + 1 < kdl_text.size() && (kdl_text[i + 1] == '"' || kdl_text[i + 1] == '#')) {
                return std::unexpected("raw KDL strings are not permitted in elevated TUN config");
            }
            if (ch == 'r' && i + 1 < kdl_text.size() && (kdl_text[i + 1] == '"' || kdl_text[i + 1] == '#')) {
                bool prev_ident = (i > 0 && is_kdl_ident_char(static_cast<unsigned char>(kdl_text[i - 1])));
                if (!prev_ident) {
                    return std::unexpected("raw KDL strings are not permitted in elevated TUN config");
                }
            }
            if (ch == '{') {
                block_stack.push_back(node_name);
                node_name.clear();
                prop_key.clear();
                out.push_back(kdl_text[i++]);
                continue;
            }
            if (ch == '}') {
                if (!block_stack.empty()) block_stack.pop_back();
                node_name.clear();
                prop_key.clear();
                out.push_back(kdl_text[i++]);
                continue;
            }
            if (ch == '\n' || ch == '\r' || ch == '\v' || ch == '\f' || ch == ';') {
                node_name.clear();
                prop_key.clear();
                out.push_back(kdl_text[i++]);
                continue;
            }
            if (ch == '(') {
                return std::unexpected("KDL type annotations are forbidden in elevated TUN config");
            }
            if (is_kdl_ident_char(static_cast<unsigned char>(ch))) {
                std::size_t start = i;
                while (i < kdl_text.size() && is_kdl_ident_char(static_cast<unsigned char>(kdl_text[i]))) ++i;
                std::string_view ident = kdl_text.substr(start, i - start);
                if (block_stack.size() <= 1 && is_forbidden_elevated_block(ident)) {
                    return std::unexpected(std::format("forbidden privileged directive '{}' in elevated TUN config", ident));
                }
                std::size_t const peek = skip_ws_and_comments(i);
                bool const is_prop_key = peek < kdl_text.size() && kdl_text[peek] == '=';
                if (node_name.empty()) node_name.assign(ident);
                else if (is_prop_key) prop_key.assign(ident);
                else prop_key.clear();
                out.append(ident);
                continue;
            }
            if (ch != '"') {
                out.push_back(kdl_text[i++]);
                continue;
            }
            if (i + 2 < kdl_text.size() && kdl_text[i + 1] == '"' && kdl_text[i + 2] == '"') {
                return std::unexpected("multi-line KDL strings are not permitted in elevated TUN config");
            }

            std::size_t const tok_start = i++;
            std::string decoded;
            bool closed = false;
            bool simple_escapes = true;
            while (i < kdl_text.size()) {
                char c = kdl_text[i++];
                if (c == '"') { closed = true; break; }
                if (c == '\\') {
                    if (i >= kdl_text.size()) break;
                    char e = kdl_text[i++];
                    switch (e) {
                    case '"': decoded.push_back('"'); break;
                    case '\\': decoded.push_back('\\'); break;
                    case '/': decoded.push_back('/'); break;
                    case 'n': decoded.push_back('\n'); break;
                    case 'r': decoded.push_back('\r'); break;
                    case 't': decoded.push_back('\t'); break;
                    default: simple_escapes = false; decoded.push_back(e); break;
                    }
                } else {
                    decoded.push_back(c);
                }
            }
            if (!closed) return std::unexpected("unterminated quoted string in config.kdl");
            if (!simple_escapes) return std::unexpected("unsupported escape sequence in elevated TUN config");
            if (decoded.find('\0') != std::string::npos) return std::unexpected("NUL byte in elevated TUN config");

            auto const raw_token = kdl_text.substr(tok_start, i - tok_start);
            std::size_t const peek = skip_ws_and_comments(i);
            bool const is_prop_key = peek < kdl_text.size() && kdl_text[peek] == '=';
            bool const is_node_name = node_name.empty();
            if (is_node_name || is_prop_key) {
                if (block_stack.size() <= 1 && is_forbidden_elevated_block(decoded)) {
                    return std::unexpected(std::format("forbidden privileged directive '{}' in elevated TUN config", decoded));
                }
                if (is_node_name) node_name = decoded;
                else prop_key = decoded;
                out.append(raw_token);
                continue;
            }
            std::string const active_key = !prop_key.empty() ? std::exchange(prop_key, {}) : node_name;
            if (decoded.empty()) {
                out.append(raw_token);
                continue;
            }

            // 1. If the string resolves strictly inside secrets_root, stage & rewrite it.
            if (has_secrets_root) {
                std::filesystem::path verified;
                auto contained = check_contained_under_root(utf8_to_fs_path(decoded), norm_root, canon_root, true, verified);
                if (!contained) return std::unexpected(contained.error());
                if (*contained) {
                    auto const key = fs_path_to_utf8(verified);
                    std::string staged_path;
                    for (auto const& [k, v] : staged_cache) {
                        if (k == key) { staged_path = v; break; }
                    }
                    if (staged_path.empty()) {
                        auto res = stage_secret(verified, staged_count);
                        if (!res) return std::unexpected(res.error());
                        staged_path = std::move(*res);
                        ++staged_count;
                        staged_cache.emplace_back(key, staged_path);
                    }
                    out.push_back('"');
                    out.append(escape_kdl_quoted(staged_path));
                    out.push_back('"');
                    continue;
                }
            }

            // 2. Enforce sandbox on secret-file directives and filesystem path directives.
            if (is_secret_file_key(active_key)) {
                return std::unexpected(std::format("secret directive '{}' must reference an existing file inside secrets_dir", active_key));
            }
            if (is_filesystem_path_key(active_key, block_stack)) {
                auto allowed = is_allowed_non_secret_path(decoded, active_key, norm_workdir, canon_workdir);
                if (!allowed) return std::unexpected(allowed.error());
                if (!*allowed) {
                    return std::unexpected(std::format("path directive '{}' outside pinned workdir is rejected in elevated TUN config", active_key));
                }
            }
            out.append(raw_token);
        }
        return StagedKdlSecretsResult{std::move(out), staged_count};
    }
}
