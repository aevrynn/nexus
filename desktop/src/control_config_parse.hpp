// Pure KDL 2.0 control-block parser (single-line, slash-continued, and multi-line `control { ... }`).
// Included by desktop/src/main_helpers.hpp and unit-tested directly.
#pragma once

namespace desktop_ui_helpers {
    inline auto read_file_text(std::filesystem::path const& path) -> std::string {
        std::ifstream in(path, std::ios::binary);
        if (!in) return {};
        std::ostringstream ss;
        ss << in.rdbuf();
        return ss.str();
    }

    struct ControlConfigParsed {
        std::string http_host = "127.0.0.1";
        std::uint16_t http_port = 19090;
        std::string bearer_token;
    };

    inline auto parse_http_listen_spec(std::string_view listen, ControlConfigParsed& out) -> void {
        if (auto colon = listen.rfind(':'); colon != std::string_view::npos) {
            auto ps = listen.substr(colon + 1);
            unsigned port = 0;
            auto [ptr, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), port);
            if (ec == std::errc{} && ptr == ps.data() + ps.size() && port >= 1 && port <= 65535) {
                std::string h(listen.substr(0, colon));
                if (h.size() >= 2 && h.front() == '[' && h.back() == ']') h = h.substr(1, h.size() - 2);
                if (h.empty() || h == "0.0.0.0") h = "127.0.0.1";
                else if (h == "::") h = "::1";
                out.http_host = std::move(h);
                out.http_port = static_cast<std::uint16_t>(port);
            }
        }
    }

    inline auto read_trimmed_token(std::filesystem::path const& tok_path) -> std::string {
        auto tok = read_file_text(tok_path);
        while (!tok.empty() && (tok.back() == '\n' || tok.back() == '\r' || tok.back() == ' ')) tok.pop_back();
        while (!tok.empty() && tok.front() == ' ') tok.erase(tok.begin());
        return tok;
    }

    namespace kdl_ctrl_detail {
        inline auto is_ident_char(char c) noexcept -> bool {
            auto u = static_cast<unsigned char>(c);
            return std::isalnum(u) || c == '-' || c == '_';
        }

        inline auto skip_comment(std::string_view s, std::size_t& i) noexcept -> bool {
            if (i + 1 >= s.size() || s[i] != '/') return false;
            if (s[i + 1] == '/') {
                i += 2;
                while (i < s.size() && s[i] != '\n') ++i;
                return true;
            }
            if (s[i + 1] == '*') {
                i += 2;
                int depth = 1;
                while (i < s.size() && depth > 0) {
                    if (i + 1 < s.size() && s[i] == '/' && s[i + 1] == '*') { ++depth; i += 2; }
                    else if (i + 1 < s.size() && s[i] == '*' && s[i + 1] == '/') { --depth; i += 2; }
                    else ++i;
                }
                return true;
            }
            return false;
        }

        inline auto read_quoted(std::string_view s, std::size_t& i) -> std::optional<std::string> {
            if (i >= s.size() || s[i] != '"') return std::nullopt;
            ++i;
            std::string out;
            while (i < s.size()) {
                char c = s[i++];
                if (c == '"') return out;
                if (c == '\\' && i < s.size()) {
                    char esc = s[i++];
                    switch (esc) {
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case '\\': out.push_back('\\'); break;
                    case '"': out.push_back('"'); break;
                    default: out.push_back(esc); break;
                    }
                    continue;
                }
                out.push_back(c);
            }
            return std::nullopt;
        }

        inline auto skip_inline_ws(std::string_view s, std::size_t& i) noexcept -> void {
            while (i < s.size()) {
                if (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') { ++i; continue; }
                if (skip_comment(s, i)) continue;
                if (s[i] == '\\') {
                    std::size_t j = i + 1;
                    while (j < s.size() && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r')) ++j;
                    if (j < s.size() && s[j] == '\n') { i = j + 1; continue; }
                }
                break;
            }
        }

        inline auto apply_control_kv(
            std::string_view key, std::string const& val,
            std::filesystem::path const& base_dir, ControlConfigParsed& out) -> void {
            if (val.empty()) return;
            if (key == "http-listen") {
                parse_http_listen_spec(val, out);
            } else if (key == "bearer-token-file") {
                std::filesystem::path tok_path(val);
                if (tok_path.is_relative() && !base_dir.empty()) tok_path = base_dir / tok_path;
                out.bearer_token = read_trimmed_token(tok_path);
            }
        }
    }

    inline auto parse_control_config(std::string_view cfg_text, std::filesystem::path const& base_dir = {}) -> ControlConfigParsed {
        using namespace kdl_ctrl_detail;
        ControlConfigParsed out{};
        std::size_t i = 0;
        int depth = 0;
        bool at_stmt = true;
        bool slashdash = false;
        while (i < cfg_text.size()) {
            char c = cfg_text[i];
            if (c == ' ' || c == '\t' || c == '\r') { ++i; continue; }
            if (c == '\n' || c == ';') { ++i; at_stmt = true; slashdash = false; continue; }
            if (skip_comment(cfg_text, i)) continue;
            if (c == '/' && i + 1 < cfg_text.size() && cfg_text[i + 1] == '-') {
                slashdash = true;
                i += 2;
                continue;
            }
            if (c == '"') {
                (void)read_quoted(cfg_text, i);
                at_stmt = false;
                continue;
            }
            if (c == '{') { ++depth; ++i; at_stmt = true; continue; }
            if (c == '}') { if (depth > 0) --depth; ++i; at_stmt = true; continue; }
            if (depth == 0 && at_stmt && is_ident_char(c)) {
                std::size_t start = i;
                while (i < cfg_text.size() && is_ident_char(cfg_text[i])) ++i;
                std::string_view word = cfg_text.substr(start, i - start);
                at_stmt = false;
                if (word != "control" || slashdash) continue;
                // Parse header properties until newline/semicolon/'{'/EOF (handling '\' continuation).
                bool has_block = false;
                while (i < cfg_text.size()) {
                    skip_inline_ws(cfg_text, i);
                    if (i >= cfg_text.size() || cfg_text[i] == '\n' || cfg_text[i] == ';') break;
                    if (cfg_text[i] == '{') { has_block = true; ++i; break; }
                    if (cfg_text[i] == '"') { (void)read_quoted(cfg_text, i); continue; }
                    if (is_ident_char(cfg_text[i])) {
                        std::size_t ks = i;
                        while (i < cfg_text.size() && is_ident_char(cfg_text[i])) ++i;
                        std::string_view key = cfg_text.substr(ks, i - ks);
                        if (i < cfg_text.size() && cfg_text[i] == '=') {
                            ++i;
                            if (auto val = read_quoted(cfg_text, i)) apply_control_kv(key, *val, base_dir, out);
                        }
                        continue;
                    }
                    ++i;
                }
                if (has_block) {
                    int inner = 1;
                    bool b_stmt = true;
                    bool b_sd = false;
                    while (i < cfg_text.size() && inner > 0) {
                        char bc = cfg_text[i];
                        if (bc == ' ' || bc == '\t' || bc == '\r') { ++i; continue; }
                        if (bc == '\n' || bc == ';') { ++i; b_stmt = true; b_sd = false; continue; }
                        if (skip_comment(cfg_text, i)) continue;
                        if (bc == '/' && i + 1 < cfg_text.size() && cfg_text[i + 1] == '-') { b_sd = true; i += 2; continue; }
                        if (bc == '"') { (void)read_quoted(cfg_text, i); b_stmt = false; continue; }
                        if (bc == '{') { ++inner; ++i; b_stmt = true; continue; }
                        if (bc == '}') { --inner; ++i; b_stmt = true; continue; }
                        if (inner == 1 && b_stmt && is_ident_char(bc)) {
                            std::size_t ks = i;
                            while (i < cfg_text.size() && is_ident_char(cfg_text[i])) ++i;
                            std::string_view key = cfg_text.substr(ks, i - ks);
                            b_stmt = false;
                            if (b_sd) continue;
                            skip_inline_ws(cfg_text, i);
                            if (i < cfg_text.size() && cfg_text[i] == '=') { ++i; skip_inline_ws(cfg_text, i); }
                            if (auto val = read_quoted(cfg_text, i)) apply_control_kv(key, *val, base_dir, out);
                            continue;
                        }
                        ++i;
                        b_stmt = false;
                    }
                }
                break;
            }
            ++i;
            at_stmt = false;
        }
        return out;
    }
}
