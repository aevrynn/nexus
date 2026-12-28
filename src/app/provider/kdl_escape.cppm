// Unified KDL 2.0 string escaping & UTF-8 validation shared across provider & workspace compiler.
export module provider.kdl_escape;
import std;

export namespace provider {
    namespace kdl_escape_detail {
        constexpr auto is_cont(unsigned char b) noexcept -> bool {
            return (b & 0xC0u) == 0x80u;
        }

        // Decodes one UTF-8 scalar value at s[i], advancing i. Returns std::nullopt (advancing by 1) on invalid UTF-8.
        constexpr auto decode_utf8_scalar(std::string_view s, std::size_t& i) noexcept -> std::optional<char32_t> {
            auto const b0 = static_cast<unsigned char>(s[i]);
            if (b0 < 0x80u) {
                ++i;
                return static_cast<char32_t>(b0);
            }
            if (b0 >= 0xC2u && b0 <= 0xDFu && i + 1u < s.size()) {
                auto const b1 = static_cast<unsigned char>(s[i + 1u]);
                if (is_cont(b1)) {
                    i += 2u;
                    return static_cast<char32_t>(((b0 & 0x1Fu) << 6) | (b1 & 0x3Fu));
                }
            } else if (b0 >= 0xE0u && b0 <= 0xEFu && i + 2u < s.size()) {
                auto const b1 = static_cast<unsigned char>(s[i + 1u]);
                auto const b2 = static_cast<unsigned char>(s[i + 2u]);
                if (is_cont(b1) && is_cont(b2) &&
                    !(b0 == 0xE0u && b1 < 0xA0u) &&
                    !(b0 == 0xEDu && b1 >= 0xA0u)) {
                    i += 3u;
                    return static_cast<char32_t>(((b0 & 0x0Fu) << 12) | ((b1 & 0x3Fu) << 6) | (b2 & 0x3Fu));
                }
            } else if (b0 >= 0xF0u && b0 <= 0xF4u && i + 3u < s.size()) {
                auto const b1 = static_cast<unsigned char>(s[i + 1u]);
                auto const b2 = static_cast<unsigned char>(s[i + 2u]);
                auto const b3 = static_cast<unsigned char>(s[i + 3u]);
                if (is_cont(b1) && is_cont(b2) && is_cont(b3) &&
                    !(b0 == 0xF0u && b1 < 0x90u) &&
                    !(b0 == 0xF4u && b1 >= 0x90u)) {
                    i += 4u;
                    return static_cast<char32_t>(((b0 & 0x07u) << 18) | ((b1 & 0x3Fu) << 12) |
                                                 ((b2 & 0x3Fu) << 6) | (b3 & 0x3Fu));
                }
            }
            ++i;
            return std::nullopt;
        }

        constexpr auto is_kdl2_forbidden_or_control(char32_t cp) noexcept -> bool {
            if (cp <= 0x1Fu || cp == 0x7Fu || cp == 0x85u) return true;
            if (cp == 0x2028u || cp == 0x2029u || cp == 0xFEFFu) return true;
            if (cp == 0x200Eu || cp == 0x200Fu) return true;
            if (cp >= 0x202Au && cp <= 0x202Eu) return true;
            if (cp >= 0x2066u && cp <= 0x2069u) return true;
            return false;
        }
    }

    // Display names and device labels omit invalid bytes and ASCII controls.
    // Truncate only on complete UTF-8 scalar boundaries.
    [[nodiscard]] auto clean_utf8_label(std::string_view s, std::size_t limit) -> std::string {
        std::string out;
        out.reserve(std::min(s.size(), limit));
        for (std::size_t i = 0; i < s.size();) {
            auto const start = i;
            auto const cp = kdl_escape_detail::decode_utf8_scalar(s, i);
            if (!cp || *cp < 0x20u || *cp == 0x7fu) continue;
            auto const len = i - start;
            if (out.size() + len > limit) break;
            out.append(s.data() + start, len);
        }
        return out;
    }

    // Replaces any invalid UTF-8 byte sequences with U+FFFD so output is strictly valid UTF-8.
    [[nodiscard]] inline auto sanitize_utf8_text(std::string_view s) -> std::string {
        std::string out;
        out.reserve(s.size());
        for (std::size_t i = 0; i < s.size();) {
            std::size_t const start = i;
            if (kdl_escape_detail::decode_utf8_scalar(s, i).has_value()) {
                out.append(s.data() + start, i - start);
            } else {
                out.append("\xef\xbf\xbd", 3u);
            }
        }
        return out;
    }

    // Emits a KDL 2.0 quoted string with strict UTF-8 validation and full escaping of quotes,
    // backslashes, control characters (U+0000..U+001F, U+007F, U+0085), line/paragraph separators
    // (U+2028, U+2029), BOM (U+FEFF), and directional bidi controls (U+200E..U+200F, U+202A..U+202E, U+2066..U+2069).
    inline auto append_kdl_quoted(std::string& out, std::string_view s) -> void {
        out.push_back('"');
        for (std::size_t i = 0; i < s.size();) {
            std::size_t const start = i;
            auto decoded = kdl_escape_detail::decode_utf8_scalar(s, i);
            if (!decoded) {
                out.append("\xef\xbf\xbd", 3u);
                continue;
            }
            char32_t const cp = *decoded;
            if (cp == U'"') { out.append("\\\""); continue; }
            if (cp == U'\\') { out.append("\\\\"); continue; }
            if (cp == U'\n') { out.append("\\n"); continue; }
            if (cp == U'\r') { out.append("\\r"); continue; }
            if (cp == U'\t') { out.append("\\t"); continue; }
            if (cp == U'\b') { out.append("\\b"); continue; }
            if (cp == U'\f') { out.append("\\f"); continue; }
            if (kdl_escape_detail::is_kdl2_forbidden_or_control(cp)) {
                out.append(std::format("\\u{{{:x}}}", static_cast<std::uint32_t>(cp)));
                continue;
            }
            out.append(s.data() + start, i - start);
        }
        out.push_back('"');
    }

    [[nodiscard]] inline auto kdl_quote_v2(std::string_view s) -> std::string {
        std::string out;
        out.reserve(s.size() + 2u);
        append_kdl_quoted(out, s);
        return out;
    }

    // Glaze normally produces clean JSON. Keep its allocation and copy only
    // the spans around malformed UTF-8 or raw control bytes in strings.
    inline auto sanitize_json_payload(std::string& json) -> void {
        std::string fixed;
        std::size_t clean = 0;
        bool in_string = false, escaped = false;
        for (std::size_t i = 0; i < json.size();) {
            auto const start = i;
            auto c = static_cast<unsigned char>(json[i]);
            if (c >= 0x80) {
                escaped = false;
                if (kdl_escape_detail::decode_utf8_scalar(json, i)) continue;
            } else {
                ++i;
                if (escaped) { escaped = false; continue; }
                if (c == '"') in_string = !in_string;
                if (!in_string) continue;
                if (c == '\\') escaped = true;
                if (c >= 0x20) continue;
            }
            if (!clean) fixed.reserve(json.size());
            fixed.append(json, clean, start - clean);
            if (c >= 0x80) fixed.append("\xef\xbf\xbd", 3);
            else {
                constexpr char hex[] = "0123456789abcdef";
                fixed.append("\\u00");
                fixed.push_back(hex[c >> 4]);
                fixed.push_back(hex[c & 15]);
            }
            clean = i;
        }
        if (clean) {
            fixed.append(json, clean);
            json.swap(fixed);
        }
    }
}

export namespace provider::kdl_emit {
    // Borrow only for the duration of an insertion. Escape directly into the result.
    struct Quoted { std::string_view text; };

    class Writer {
        std::string text_;
    public:
        [[nodiscard]] auto view() const noexcept -> std::string_view { return text_; }
        [[gnu::noinline]] auto operator<<(std::string_view s) -> Writer& { text_.append(s); return *this; }
        // Most KDL fields are a literal prefix, one escaped value and a newline.
        [[gnu::noinline]] auto quoted_line(std::string_view prefix, std::string_view value) -> void {
            text_.append(prefix);
            append_kdl_quoted(text_, value);
            text_.push_back('\n');
        }
        auto operator<<(char c) -> Writer& { text_.push_back(c); return *this; }
        auto operator<<(Quoted s) -> Writer& { append_kdl_quoted(text_, s.text); return *this; }
        template<std::integral T>
        [[gnu::noinline]] auto operator<<(T value) -> Writer& {
            char digits[std::numeric_limits<T>::digits10 + 3];
            auto const end = std::to_chars(digits, digits + sizeof(digits), value).ptr;
            text_.append(digits, static_cast<std::size_t>(end - digits));
            return *this;
        }
        [[nodiscard]] auto finish() && -> std::string { return std::move(text_); }
    };
}
