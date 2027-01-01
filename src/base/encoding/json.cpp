module encoding.json;
import std;

namespace encoding {
    namespace detail {
        auto append_json_escaped(std::string& out, std::string_view in) -> void {
            auto is_cont = [](unsigned char b) noexcept { return (b & 0xC0u) == 0x80u; };
            for (std::size_t i = 0; i < in.size();) {
                auto first = i;
                while (i < in.size()) {
                    auto byte = static_cast<unsigned char>(in[i]);
                    if (byte < 0x20u || byte >= 0x80u || byte == '"' || byte == '\\') break;
                    ++i;
                }
                if (i != first) out.append(in.data() + first, i - first);
                if (i == in.size()) break;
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
                        constexpr std::string_view hex = "0123456789abcdef";
                        char escape[] = {'\\', 'u', '0', '0', hex[c >> 4], hex[c & 15u]};
                        out.append(escape, sizeof(escape));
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
}
