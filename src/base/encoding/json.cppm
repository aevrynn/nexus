export module encoding.json;
import std;

export namespace encoding {
    namespace detail {
        inline auto append_json_escaped(std::string& out, std::string_view in) -> void {
            auto is_cont = [](unsigned char b) noexcept { return (b & 0xC0u) == 0x80u; };
            for (std::size_t i = 0; i < in.size();) {
                auto c = static_cast<unsigned char>(in[i]);
                if (c < 0x80u) {
                    switch (c) {
                    case '"': out += "\\\""; break;
                    case '\\': out += "\\\\"; break;
                    case '\b': out += "\\b"; break;
                    case '\f': out += "\\f"; break;
                    case '\n': out += "\\n"; break;
                    case '\r': out += "\\r"; break;
                    case '\t': out += "\\t"; break;
                    default:
                        if (c < 0x20u) out += std::format("\\u{:04x}", unsigned(c));
                        else out.push_back(static_cast<char>(c));
                        break;
                    }
                    ++i;
                } else if (c >= 0xC2u && c <= 0xDFu && i + 1 < in.size() &&
                           is_cont(static_cast<unsigned char>(in[i + 1]))) {
                    out.append(in.data() + i, 2);
                    i += 2;
                } else if (c >= 0xE0u && c <= 0xEFu && i + 2 < in.size()) {
                    auto b1 = static_cast<unsigned char>(in[i + 1]);
                    auto b2 = static_cast<unsigned char>(in[i + 2]);
                    bool ok = is_cont(b1) && is_cont(b2) && !(c == 0xE0u && b1 < 0xA0u) && !(c == 0xEDu && b1 >= 0xA0u);
                    if (ok) { out.append(in.data() + i, 3); i += 3; }
                    else { out += "\\ufffd"; ++i; }
                } else if (c >= 0xF0u && c <= 0xF4u && i + 3 < in.size()) {
                    auto b1 = static_cast<unsigned char>(in[i + 1]);
                    auto b2 = static_cast<unsigned char>(in[i + 2]);
                    auto b3 = static_cast<unsigned char>(in[i + 3]);
                    bool ok = is_cont(b1) && is_cont(b2) && is_cont(b3) && !(c == 0xF0u && b1 < 0x90u) && !(c == 0xF4u && b1 >= 0x90u);
                    if (ok) { out.append(in.data() + i, 4); i += 4; }
                    else { out += "\\ufffd"; ++i; }
                } else {
                    out += "\\ufffd";
                    ++i;
                }
            }
        }
    }

    // Escapes JSON string contents (RFC 8259 UTF-8 safe) without surrounding quotes.
    [[nodiscard]] inline auto json_escape_raw(std::string_view in) -> std::string {
        std::string out;
        out.reserve(in.size() + 4);
        detail::append_json_escaped(out, in);
        return out;
    }

    // Append directly when serializing many values into one response.
    inline auto append_json_quote(std::string& out, std::string_view in) -> void {
        out.push_back('"');
        detail::append_json_escaped(out, in);
        out.push_back('"');
    }

    [[nodiscard]] inline auto json_quote(std::string_view in) -> std::string {
        std::string out;
        out.reserve(in.size() + 6);
        append_json_quote(out, in);
        return out;
    }
}
