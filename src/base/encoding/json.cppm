export module encoding.json;
import std;

export namespace encoding {
    namespace detail {
        auto append_json_escaped(std::string& out, std::string_view in) -> void;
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
