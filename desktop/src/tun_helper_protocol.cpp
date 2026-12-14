module desktop.tun_helper_protocol;

import std;

#include "sha256_util.hpp"

namespace desktop {
    namespace {
        auto has_any_control_char(std::string_view sv) noexcept -> bool {
            for (unsigned char c : sv) if (c < 0x20 || c == 0x7F) return true;
            return false;
        }

        auto sanitize_single_line(std::string_view sv, std::size_t max_len) -> std::string {
            std::string out;
            out.reserve(std::min(sv.size(), max_len));
            for (unsigned char c : sv) {
                if (out.size() >= max_len) break;
                out.push_back((c < 0x20 || c == 0x7F) ? ' ' : static_cast<char>(c));
            }
            while (!out.empty() && out.back() == ' ') out.pop_back();
            return out;
        }

        auto is_safe_label(std::string_view label) noexcept -> bool {
            if (label.empty() || label.size() > 128) return false;
            for (char c : label) {
                bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
                if (!ok) return false;
            }
            return true;
        }
    }

    auto parse_tun_helper_request(std::string_view raw) noexcept -> std::optional<TunHelperCommand> {
        if (raw.empty() || raw.size() > kTunHelperMaxRequestBytes) return std::nullopt;
        if (has_any_control_char(raw)) return std::nullopt;
        if (raw == "PING") return TunHelperCommand::ping;
        if (raw == "STATUS") return TunHelperCommand::status;
        if (raw == "START") return TunHelperCommand::start;
        if (raw == "STOP") return TunHelperCommand::stop;
        return std::nullopt;
    }

    auto format_tun_helper_request(TunHelperCommand cmd) noexcept -> std::string_view {
        switch (cmd) {
        case TunHelperCommand::ping: return "PING";
        case TunHelperCommand::status: return "STATUS";
        case TunHelperCommand::start: return "START";
        case TunHelperCommand::stop: return "STOP";
        }
        return "PING";
    }

    auto format_tun_helper_reply(TunHelperReply const& reply) -> std::string {
        if (!reply.ok) {
            auto msg = sanitize_single_line(reply.detail.empty() ? "helper error" : reply.detail, kTunHelperMaxReplyBytes - 5);
            return "ERR " + msg;
        }
        if (reply.running) {
            return std::format("OK RUNNING {}", reply.pid);
        }
        if (reply.detail.empty()) return "OK STOPPED";
        auto msg = sanitize_single_line(reply.detail, kTunHelperMaxReplyBytes - 4);
        return "OK " + msg;
    }

    auto parse_tun_helper_reply(std::string_view raw) -> TunHelperReply {
        TunHelperReply out{};
        if (raw.empty() || raw.size() > kTunHelperMaxReplyBytes) {
            out.detail = "empty or oversized helper reply";
            return out;
        }
        while (!raw.empty() && (raw.back() == '\n' || raw.back() == '\r')) raw.remove_suffix(1);
        if (raw.empty() || has_any_control_char(raw)) {
            out.detail = "malformed helper reply";
            return out;
        }
        if (raw == "OK STOPPED") { out.ok = true; out.running = false; out.detail = "STOPPED"; return out; }
        if (raw == "OK PONG") { out.ok = true; out.detail = "PONG"; return out; }
        if (raw.starts_with("OK RUNNING ")) {
            auto pid_sv = raw.substr(11);
            std::uint64_t pid = 0;
            auto [ptr, ec] = std::from_chars(pid_sv.data(), pid_sv.data() + pid_sv.size(), pid, 10);
            if (ec == std::errc{} && ptr == pid_sv.data() + pid_sv.size() && pid > 0) {
                out.ok = true; out.running = true; out.pid = pid; out.detail = "RUNNING";
                return out;
            }
            out.detail = "invalid PID in helper reply";
            return out;
        }
        if (raw.starts_with("OK ")) {
            out.ok = true;
            out.detail = std::string(raw.substr(3));
            return out;
        }
        if (raw.starts_with("ERR ")) {
            out.ok = false;
            out.detail = std::string(raw.substr(4));
            return out;
        }
        out.detail = "unrecognized helper reply";
        return out;
    }

    auto is_valid_sha256_hex(std::string_view hex) noexcept -> bool {
        if (hex.size() != 64) return false;
        for (char c : hex) {
            bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok) return false;
        }
        return true;
    }

    auto sha256_bytes(std::span<std::byte const> data) -> std::string {
        ws_hash::Sha256State st;
        if (!data.empty()) st.update(reinterpret_cast<std::uint8_t const*>(data.data()), data.size());
        return st.finalize_hex();
    }

    auto sha256_bytes(std::string_view data) -> std::string {
        return ws_hash::sha256_hex(data);
    }

    auto sha256_file(std::filesystem::path const& path) -> std::expected<std::string, std::string> {
        std::error_code ec;
        if (path.empty() || !std::filesystem::is_regular_file(path, ec)) {
            return std::unexpected("target file does not exist or is not a regular file");
        }
        std::ifstream in(path, std::ios::binary);
        if (!in) return std::unexpected("failed to open target file for SHA-256 verification");
        ws_hash::Sha256State st;
        std::array<std::uint8_t, 65536> buf{};
        while (in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size())) || in.gcount() > 0) {
            st.update(buf.data(), static_cast<std::size_t>(in.gcount()));
            if (in.eof()) break;
        }
        if (in.bad()) return std::unexpected("I/O error reading target file for SHA-256");
        return st.finalize_hex();
    }

    auto validate_windows_sid(std::string_view sid) noexcept -> bool {
        if (sid.size() < 7 || sid.size() > 184 || !sid.starts_with("S-1-")) return false;
        std::string_view rem = sid.substr(4);
        std::size_t parts = 0;
        while (!rem.empty()) {
            auto dash = rem.find('-');
            auto tok = dash == std::string_view::npos ? rem : rem.substr(0, dash);
            if (tok.empty() || tok.size() > 10) return false;
            if (tok.size() > 1 && tok.front() == '0') return false;
            std::uint64_t val = 0;
            auto [ptr, ec] = std::from_chars(tok.data(), tok.data() + tok.size(), val, 10);
            if (ec != std::errc{} || ptr != tok.data() + tok.size()) return false;
            if (parts == 0) {
                if (val > 281474976710655ULL) return false;
            } else if (val > 0xFFFFFFFFULL) {
                return false;
            }
            ++parts;
            if (dash == std::string_view::npos) break;
            rem = rem.substr(dash + 1);
            if (rem.empty()) return false;
        }
        return parts >= 2 && parts <= 16;
    }

    auto build_win_helper_pipe_sddl(std::string_view owner_sid) -> std::expected<std::string, std::string> {
        if (!validate_windows_sid(owner_sid)) return std::unexpected("invalid Windows owner SID");
        return std::format("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{})", owner_sid);
    }

    namespace {
        auto escape_xml_text(std::string_view text) -> std::string {
            std::string out;
            out.reserve(text.size() + 16);
            for (char c : text) {
                switch (c) {
                case '&': out += "&amp;"; break;
                case '<': out += "&lt;"; break;
                case '>': out += "&gt;"; break;
                case '"': out += "&quot;"; break;
                case '\'': out += "&apos;"; break;
                default: out.push_back(c); break;
                }
            }
            return out;
        }
    }

    auto render_macos_tun_helper_plist(
        std::string_view helper_binary,
        std::string_view label,
        std::string_view log_path) -> std::expected<std::string, std::string> {
        if (helper_binary.empty() || helper_binary.front() != '/' || has_any_control_char(helper_binary)) {
            return std::unexpected("helper binary must be an absolute path without control characters");
        }
        if (!is_safe_label(label)) return std::unexpected("invalid LaunchDaemon label");
        if (log_path.empty() || log_path.front() != '/' || has_any_control_char(log_path)) {
            return std::unexpected("log path must be an absolute path without control characters");
        }
        auto const esc_label = escape_xml_text(label);
        auto const esc_bin = escape_xml_text(helper_binary);
        auto const esc_log = escape_xml_text(log_path);
        return std::format(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            "<plist version=\"1.0\">\n"
            "<dict>\n"
            "    <key>Label</key>\n"
            "    <string>{}</string>\n"
            "    <key>ProgramArguments</key>\n"
            "    <array>\n"
            "        <string>{}</string>\n"
            "        <string>--daemon</string>\n"
            "    </array>\n"
            "    <key>RunAtLoad</key>\n"
            "    <true/>\n"
            "    <key>KeepAlive</key>\n"
            "    <true/>\n"
            "    <key>StandardOutPath</key>\n"
            "    <string>{}</string>\n"
            "    <key>StandardErrorPath</key>\n"
            "    <string>{}</string>\n"
            "</dict>\n"
            "</plist>\n",
            esc_label, esc_bin, esc_log, esc_log);
    }

    auto quote_posix_sh_arg(std::string_view arg) -> std::expected<std::string, std::string> {
        if (arg.contains('\0')) return std::unexpected("shell argument contains embedded NUL byte");
        std::string out;
        out.reserve(arg.size() + 8);
        out.push_back('\'');
        for (char c : arg) {
            if (c == '\'') out += "'\\''";
            else out.push_back(c);
        }
        out.push_back('\'');
        return out;
    }

    auto escape_applescript_string(std::string_view text) -> std::expected<std::string, std::string> {
        if (has_any_control_char(text)) return std::unexpected("AppleScript string contains control characters");
        std::string out;
        out.reserve(text.size() + 8);
        for (char c : text) {
            if (c == '\\' || c == '"') out.push_back('\\');
            out.push_back(c);
        }
        return out;
    }

    auto build_macos_osascript_admin_script(std::span<std::string_view const> argv)
        -> std::expected<std::string, std::string> {
        if (argv.empty()) return std::unexpected("osascript argv cannot be empty");
        std::string shell_cmd;
        for (std::size_t i = 0; i < argv.size(); ++i) {
            if (has_any_control_char(argv[i])) return std::unexpected("argv element contains control characters");
            auto quoted = quote_posix_sh_arg(argv[i]);
            if (!quoted) return std::unexpected(quoted.error());
            if (i > 0) shell_cmd.push_back(' ');
            shell_cmd += *quoted;
        }
        auto escaped = escape_applescript_string(shell_cmd);
        if (!escaped) return std::unexpected(escaped.error());
        return std::format("do shell script \"{}\" with administrator privileges", *escaped);
    }

    auto serialize_tun_helper_config(TunHelperPinnedConfig const& cfg) -> std::expected<std::string, std::string> {
        if (cfg.binary.empty() || cfg.config.empty() || cfg.owner.empty()) {
            return std::unexpected("binary, config, and owner are required in pinned config");
        }
        if (!is_valid_sha256_hex(cfg.sha256)) return std::unexpected("invalid SHA-256 hex digest");
        if (has_any_control_char(cfg.binary) || has_any_control_char(cfg.config) ||
            has_any_control_char(cfg.workdir) || has_any_control_char(cfg.owner) ||
            has_any_control_char(cfg.staged_binary)) {
            return std::unexpected("pinned config fields cannot contain control characters");
        }
        std::string lower_sha(cfg.sha256);
        for (char& c : lower_sha) if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
        auto out = std::format("binary={}\nsha256={}\nconfig={}\nworkdir={}\nowner={}\n",
            cfg.binary, lower_sha, cfg.config, cfg.workdir, cfg.owner);
        if (!cfg.staged_binary.empty()) out += std::format("staged_binary={}\n", cfg.staged_binary);
        return out;
    }

    auto parse_tun_helper_config(std::string_view text) -> std::expected<TunHelperPinnedConfig, std::string> {
        TunHelperPinnedConfig cfg{};
        bool has_bin = false, has_sha = false, has_cfg = false, has_wd = false, has_own = false, has_staged = false;
        while (!text.empty()) {
            auto nl = text.find('\n');
            auto line = nl == std::string_view::npos ? text : text.substr(0, nl);
            text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            if (line.empty()) continue;
            if (has_any_control_char(line)) return std::unexpected("control character in pinned config");
            auto eq = line.find('=');
            if (eq == std::string_view::npos || eq == 0) return std::unexpected("malformed line in pinned config");
            auto key = line.substr(0, eq);
            auto val = line.substr(eq + 1);
            if (key == "binary") { if (has_bin) return std::unexpected("duplicate binary key"); cfg.binary = std::string(val); has_bin = true; }
            else if (key == "sha256") {
                if (has_sha) return std::unexpected("duplicate sha256 key");
                if (!is_valid_sha256_hex(val)) return std::unexpected("invalid sha256 value");
                cfg.sha256 = std::string(val);
                for (char& c : cfg.sha256) if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
                has_sha = true;
            }
            else if (key == "config") { if (has_cfg) return std::unexpected("duplicate config key"); cfg.config = std::string(val); has_cfg = true; }
            else if (key == "workdir") { if (has_wd) return std::unexpected("duplicate workdir key"); cfg.workdir = std::string(val); has_wd = true; }
            else if (key == "owner") { if (has_own) return std::unexpected("duplicate owner key"); cfg.owner = std::string(val); has_own = true; }
            else if (key == "staged_binary") { if (has_staged) return std::unexpected("duplicate staged_binary key"); cfg.staged_binary = std::string(val); has_staged = true; }
            else return std::unexpected("unknown key in pinned config");
        }
        if (!has_bin || !has_sha || !has_cfg || !has_own || cfg.binary.empty() || cfg.config.empty() || cfg.owner.empty()) {
            return std::unexpected("missing required field in pinned config");
        }
        return cfg;
    }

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

        auto check_contained_secret_file(
            std::filesystem::path const& cand,
            std::filesystem::path const& canon_root,
            std::filesystem::path& out_verified) -> std::expected<bool, std::string> {
            if (!cand.is_absolute()) return false;
            auto const norm = cand.lexically_normal();
            auto const rel = norm.lexically_relative(canon_root);
            if (rel.empty() || rel == "." || *rel.begin() == "..") return false;
            for (auto const& comp : rel) {
                if (comp == ".." || comp == ".") return false;
            }
            std::filesystem::path cur = canon_root;
            std::error_code ec;
            for (auto const& comp : rel) {
                cur /= comp;
                auto const st = std::filesystem::symlink_status(cur, ec);
                if (ec) {
                    if (ec == std::errc::no_such_file_or_directory) return false;
                    return std::unexpected("failed to inspect referenced secret path");
                }
                if (std::filesystem::is_symlink(st)) {
                    return std::unexpected("referenced secret path contains a symlink");
                }
            }
            auto const final_st = std::filesystem::symlink_status(cur, ec);
            if (ec || !std::filesystem::is_regular_file(final_st)) return false;
            out_verified = std::move(cur);
            return true;
        }
    }

    auto rewrite_kdl_secret_paths(
        std::string_view kdl_text,
        std::filesystem::path const& secrets_root,
        StageSecretCallback const& stage_secret) -> std::expected<StagedKdlSecretsResult, std::string> {
        if (!stage_secret) return std::unexpected("missing secret staging callback");
        if (secrets_root.empty()) return StagedKdlSecretsResult{std::string(kdl_text), 0};
        std::error_code ec;
        auto const root_st = std::filesystem::symlink_status(secrets_root, ec);
        if (ec == std::errc::no_such_file_or_directory || !std::filesystem::exists(root_st)) {
            return StagedKdlSecretsResult{std::string(kdl_text), 0};
        }
        if (ec || std::filesystem::is_symlink(root_st) || !std::filesystem::is_directory(root_st)) {
            return std::unexpected("secrets directory must be a non-symlink directory");
        }
        auto const canon_root = std::filesystem::canonical(secrets_root, ec);
        if (ec || canon_root.empty()) return std::unexpected("failed to canonicalize secrets directory");

        std::string out;
        out.reserve(kdl_text.size() + 256);
        std::vector<std::pair<std::string, std::string>> staged_cache;
        std::size_t staged_count = 0;

        for (std::size_t i = 0; i < kdl_text.size();) {
            if (i + 1 < kdl_text.size() && kdl_text[i] == '/' && kdl_text[i + 1] == '/') {
                auto nl = kdl_text.find('\n', i);
                std::size_t end = nl == std::string_view::npos ? kdl_text.size() : nl + 1;
                out.append(kdl_text.substr(i, end - i));
                i = end;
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
            if (kdl_text[i] != '"') {
                out.push_back(kdl_text[i++]);
                continue;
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
            auto const raw_token = kdl_text.substr(tok_start, i - tok_start);
            if (!simple_escapes || decoded.empty() || decoded.find('\0') != std::string::npos) {
                out.append(raw_token);
                continue;
            }
            std::filesystem::path verified;
            auto contained = check_contained_secret_file(utf8_to_fs_path(decoded), canon_root, verified);
            if (!contained) return std::unexpected(contained.error());
            if (!*contained) {
                out.append(raw_token);
                continue;
            }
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
        }
        return StagedKdlSecretsResult{std::move(out), staged_count};
    }
}
