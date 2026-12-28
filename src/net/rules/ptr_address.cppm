// Reverse DNS names carry octets or individual nibbles in reverse order.
export module dns.ptr_address;
import std;
import rules;

export namespace dns {
    [[nodiscard]] inline auto parse_ptr_address(std::string_view qname) noexcept
        -> std::optional<rules::ProgramAddress> {
        if (qname.ends_with('.')) qname.remove_suffix(1);
        auto ieq_suffix = [](std::string_view s, std::string_view suffix) noexcept {
            if (s.size() <= suffix.size()) return false;
            auto tail = s.substr(s.size() - suffix.size());
            for (std::size_t i = 0; i < suffix.size(); ++i) {
                auto c = static_cast<unsigned char>(tail[i]);
                if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c + ('a' - 'A'));
                if (c != static_cast<unsigned char>(suffix[i])) return false;
            }
            return true;
        };
        if (ieq_suffix(qname, ".in-addr.arpa")) {
            auto labels = qname.substr(0, qname.size() - 13);
            std::array<std::uint8_t, 4> octets{};
            std::size_t pos = 0;
            for (int idx = 3; idx >= 0; --idx) {
                if (pos >= labels.size()) return std::nullopt;
                auto dot = labels.find('.', pos);
                auto part = dot == std::string_view::npos ? labels.substr(pos) : labels.substr(pos, dot - pos);
                if (part.empty() || part.size() > 3 || (part.size() > 1 && part[0] == '0'))
                    return std::nullopt;
                unsigned value = 0;
                for (char ch : part) {
                    if (ch < '0' || ch > '9') return std::nullopt;
                    value = value * 10u + static_cast<unsigned>(ch - '0');
                }
                if (value > 255u) return std::nullopt;
                octets[static_cast<std::size_t>(idx)] = static_cast<std::uint8_t>(value);
                if (idx == 0) {
                    if (dot != std::string_view::npos) return std::nullopt;
                } else {
                    if (dot == std::string_view::npos) return std::nullopt;
                    pos = dot + 1;
                }
            }
            rules::ProgramAddress out{};
            out.size = 4;
            std::ranges::copy(octets, out.bytes.begin());
            return out;
        }
        if (ieq_suffix(qname, ".ip6.arpa")) {
            auto labels = qname.substr(0, qname.size() - 9);
            if (labels.size() != 63) return std::nullopt;
            rules::ProgramAddress out{};
            out.size = 16;
            for (std::size_t i = 0; i < 32; ++i) {
                if (i > 0 && labels[i * 2 - 1] != '.') return std::nullopt;
                char ch = labels[i * 2];
                std::uint8_t nibble = 0;
                if (ch >= '0' && ch <= '9') nibble = static_cast<std::uint8_t>(ch - '0');
                else if (ch >= 'a' && ch <= 'f') nibble = static_cast<std::uint8_t>(10 + (ch - 'a'));
                else if (ch >= 'A' && ch <= 'F') nibble = static_cast<std::uint8_t>(10 + (ch - 'A'));
                else return std::nullopt;
                std::size_t byte_idx = 15u - (i / 2u);
                if ((i & 1u) == 0u) out.bytes[byte_idx] |= nibble;
                else out.bytes[byte_idx] |= static_cast<std::uint8_t>(nibble << 4u);
            }
            return out;
        }
        return std::nullopt;
    }
}
