module encoding.base64;
import std;

namespace encoding {
    namespace {
        inline constexpr std::string_view kStdAlphabet =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        inline constexpr std::string_view kUrlAlphabet =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

        [[nodiscard]] constexpr auto std_digit(char c) noexcept -> int {
            if (c >= 'A' && c <= 'Z') return c - 'A';
            if (c >= 'a' && c <= 'z') return c - 'a' + 26;
            if (c >= '0' && c <= '9') return c - '0' + 52;
            if (c == '+') return 62;
            if (c == '/') return 63;
            return -1;
        }

        [[nodiscard]] constexpr auto url_digit(char c) noexcept -> int {
            if (c >= 'A' && c <= 'Z') return c - 'A';
            if (c >= 'a' && c <= 'z') return c - 'a' + 26;
            if (c >= '0' && c <= '9') return c - '0' + 52;
            if (c == '-') return 62;
            if (c == '_') return 63;
            return -1;
        }
    }

    auto decode_base64_exact(std::span<char const> input, std::span<std::uint8_t> output) noexcept -> bool {
        if (input.size() != ((output.size() + 2) / 3) * 4) return false;
        std::size_t out = 0;
        for (std::size_t i = 0; i < input.size(); i += 4) {
            int a = std_digit(input[i]);
            int b = std_digit(input[i + 1]);
            int c = input[i + 2] == '=' ? -1 : std_digit(input[i + 2]);
            int d = input[i + 3] == '=' ? -1 : std_digit(input[i + 3]);
            auto remaining = output.size() - out;
            if (a < 0 || b < 0 || (remaining > 1 && c < 0) || (remaining > 2 && d < 0) ||
                (remaining == 1 && (input[i + 2] != '=' || input[i + 3] != '=' || (b & 15))) ||
                (remaining == 2 && (input[i + 3] != '=' || (c & 3)))) return false;
            output[out++] = static_cast<std::uint8_t>((a << 2) | (b >> 4));
            if (remaining > 1) output[out++] = static_cast<std::uint8_t>((b << 4) | (c >> 2));
            if (remaining > 2) output[out++] = static_cast<std::uint8_t>((c << 6) | d);
        }
        return true;
    }

    auto append_base64(std::string& out, std::span<std::uint8_t const> input, bool url_safe, bool pad) -> void {
        auto const alpha = url_safe ? kUrlAlphabet : kStdAlphabet;
        for (std::size_t i = 0; i < input.size(); i += 3) {
            std::uint32_t v = static_cast<std::uint32_t>(input[i]) << 16;
            if (i + 1 < input.size()) v |= static_cast<std::uint32_t>(input[i + 1]) << 8;
            if (i + 2 < input.size()) v |= static_cast<std::uint32_t>(input[i + 2]);
            out.push_back(alpha[(v >> 18) & 0x3fu]);
            out.push_back(alpha[(v >> 12) & 0x3fu]);
            if (i + 1 < input.size()) out.push_back(alpha[(v >> 6) & 0x3fu]);
            else if (pad) out.push_back('=');
            if (i + 2 < input.size()) out.push_back(alpha[v & 0x3fu]);
            else if (pad) out.push_back('=');
        }
    }

    auto encode_base64(std::span<std::uint8_t const> input, bool url_safe, bool pad) -> std::string {
        std::string out;
        out.reserve(((input.size() + 2) / 3) * 4);
        append_base64(out, input, url_safe, pad);
        return out;
    }

    auto encode_base64url(std::span<std::uint8_t const> input, bool pad) -> std::string {
        return encode_base64(input, true, pad);
    }

    auto decode_base64_strict(std::string_view in, std::span<std::uint8_t> out) noexcept
        -> std::optional<std::size_t> {
        if (in.empty() || in.size() % 4 != 0) return std::nullopt;
        std::size_t pad = 0;
        if (in.back() == '=') ++pad;
        if (in.size() >= 2 && in[in.size() - 2] == '=') ++pad;
        if (pad > 0 && in.back() != '=') return std::nullopt;
        std::size_t const expected = (in.size() / 4) * 3 - pad;
        if (expected > out.size()) return std::nullopt;
        std::size_t written = 0;
        for (std::size_t i = 0; i < in.size(); i += 4) {
            bool last = (i + 4 == in.size());
            int a = std_digit(in[i]);
            int b = std_digit(in[i + 1]);
            int c = (last && in[i + 2] == '=') ? -2 : std_digit(in[i + 2]);
            int d = (last && in[i + 3] == '=') ? -2 : std_digit(in[i + 3]);
            if (a < 0 || b < 0 || c == -1 || d == -1) return std::nullopt;
            if (c == -2 && d != -2) return std::nullopt;
            if (last && pad == 1 && (c & 3) != 0) return std::nullopt;
            if (last && pad == 2 && (b & 15) != 0) return std::nullopt;
            out[written++] = static_cast<std::uint8_t>((a << 2) | (b >> 4));
            if (c >= 0) out[written++] = static_cast<std::uint8_t>(((b & 15) << 4) | (c >> 2));
            if (d >= 0) out[written++] = static_cast<std::uint8_t>(((c & 3) << 6) | d);
        }
        return written;
    }

    auto decode_base64_strict(std::string_view in, std::vector<std::uint8_t>& out) -> bool {
        if (in.empty() || in.size() % 4 != 0) return false;
        std::size_t pad = 0;
        if (in.back() == '=') ++pad;
        if (in.size() >= 2 && in[in.size() - 2] == '=') ++pad;
        if (pad > 0 && in.back() != '=') return false;
        std::size_t const expected = (in.size() / 4) * 3 - pad;
        std::size_t const base = out.size();
        out.resize(base + expected);
        auto written = decode_base64_strict(in, std::span(out).subspan(base));
        if (!written) {
            out.resize(base);
            return false;
        }
        return true;
    }

    auto decode_base64_pem(std::string_view text, bool allow_url_safe) -> std::optional<std::vector<std::uint8_t>> {
        std::vector<std::uint8_t> out;
        out.reserve((text.size() / 4) * 3);
        std::uint32_t acc = 0;
        std::size_t chars = 0;
        int bits = 0, pad = 0;
        for (unsigned char c : text) {
            if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
            if (c == '=') { ++pad; continue; }
            if (pad > 0) return std::nullopt;
            char m = static_cast<char>(c);
            if (allow_url_safe) {
                if (m == '-') m = '+';
                else if (m == '_') m = '/';
            }
            int val = std_digit(m);
            if (val < 0) return std::nullopt;
            ++chars;
            acc = (acc << 6) | static_cast<std::uint32_t>(val);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.push_back(static_cast<std::uint8_t>((acc >> bits) & 0xffu));
            }
        }
        if (pad > 2 || bits >= 6 || (bits > 0 && (acc & ((1u << bits) - 1u)) != 0)) return std::nullopt;
        if ((chars % 4u) == 1u) return std::nullopt;
        if (pad > 0 && (chars == 0 || ((chars + static_cast<std::size_t>(pad)) % 4u) != 0u)) return std::nullopt;
        return out;
    }

    auto decode_base64url(std::string_view in, bool allow_padding, std::size_t max_bytes)
        -> std::optional<std::vector<std::uint8_t>> {
        if (in.empty()) return std::vector<std::uint8_t>{};
        if (allow_padding) {
            std::size_t pad = 0;
            while (!in.empty() && in.back() == '=') {
                if (++pad > 2) return std::nullopt;
                in.remove_suffix(1);
            }
            if (in.empty()) return std::nullopt;
            if (pad > 0 && (in.size() + pad) % 4u != 0u) return std::nullopt;
        }
        if ((in.size() % 4u) == 1u) return std::nullopt;
        std::size_t const expected = (in.size() / 4u) * 3u + ((in.size() % 4u) == 3u ? 2u : (in.size() % 4u) == 2u ? 1u : 0u);
        if (expected > max_bytes) return std::nullopt;
        std::vector<std::uint8_t> out;
        out.reserve(expected);
        std::uint32_t acc = 0;
        int bits = 0;
        for (char c : in) {
            int v = url_digit(c);
            if (v < 0) return std::nullopt;
            acc = (acc << 6) | static_cast<std::uint32_t>(v);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.push_back(static_cast<std::uint8_t>((acc >> bits) & 0xffu));
            }
        }
        if (bits >= 6 || (bits > 0 && (acc & ((1u << bits) - 1u)) != 0)) return std::nullopt;
        return out;
    }

    auto decode_base64_flexible(std::string_view in) -> std::optional<std::string> {
        std::string out;
        out.reserve((in.size() / 4) * 3);
        std::uint32_t acc = 0;
        int bits = 0;
        for (char ch : in) {
            if (ch == '=' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\f' || ch == '\v') continue;
            char m = ch == '-' ? '+' : (ch == '_' ? '/' : ch);
            int val = std_digit(m);
            if (val < 0) return std::nullopt;
            acc = (acc << 6) | static_cast<std::uint32_t>(val);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.push_back(static_cast<char>((acc >> bits) & 0xffu));
            }
        }
        return out;
    }
}
