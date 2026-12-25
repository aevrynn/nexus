export module desktop.loopback_ipv6;
import std;

export namespace desktop::net_detail {
    [[nodiscard]] auto is_ipv6_loopback_addr(std::string_view host) noexcept -> bool;
}

module :private;

// RFC 4291 compressed, expanded and mixed IPv4-tail address forms.
namespace desktop::net_detail {
    auto is_ipv6_loopback_addr(std::string_view host) noexcept -> bool {
        if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
            host = host.substr(1, host.size() - 2);
        }
        if (host.empty() || !host.contains(':')) return false;
        auto parse_ipv4_tail = [](std::string_view tok, std::uint16_t& hi, std::uint16_t& lo) noexcept -> bool {
            std::array<std::uint16_t, 4> oct{};
            std::size_t idx = 0;
            for (std::size_t pos = 0;;) {
                auto dot = tok.find('.', pos);
                auto part = (dot == std::string_view::npos) ? tok.substr(pos) : tok.substr(pos, dot - pos);
                if (idx >= 4 || part.empty() || part.size() > 3 || (part.size() > 1 && part.front() == '0')) {
                    return false;
                }
                std::uint16_t v = 0;
                for (char ch : part) {
                    if (ch < '0' || ch > '9') return false;
                    v = static_cast<std::uint16_t>(v * 10 + static_cast<std::uint16_t>(ch - '0'));
                }
                if (v > 255) return false;
                oct[idx++] = v;
                if (dot == std::string_view::npos) break;
                pos = dot + 1;
            }
            if (idx != 4) return false;
            hi = static_cast<std::uint16_t>((oct[0] << 8) | oct[1]);
            lo = static_cast<std::uint16_t>((oct[2] << 8) | oct[3]);
            return true;
        };
        auto parse_side = [&](std::string_view side, bool allow_ipv4_tail,
                              std::array<std::uint16_t, 8>& dst, std::size_t& count) noexcept -> bool {
            count = 0;
            if (side.empty()) return true;
            for (std::size_t pos = 0;;) {
                auto colon = side.find(':', pos);
                bool const is_last = (colon == std::string_view::npos);
                auto tok = is_last ? side.substr(pos) : side.substr(pos, colon - pos);
                if (allow_ipv4_tail && is_last && tok.contains('.')) {
                    std::uint16_t hi = 0, lo = 0;
                    if (count + 2 > 8 || !parse_ipv4_tail(tok, hi, lo)) return false;
                    dst[count++] = hi;
                    dst[count++] = lo;
                    return true;
                }
                if (count >= 8 || tok.empty() || tok.size() > 4) return false;
                std::uint16_t val = 0;
                for (char ch : tok) {
                    std::uint16_t d = 16;
                    if (ch >= '0' && ch <= '9') d = static_cast<std::uint16_t>(ch - '0');
                    else if (ch >= 'a' && ch <= 'f') d = static_cast<std::uint16_t>(ch - 'a' + 10);
                    else if (ch >= 'A' && ch <= 'F') d = static_cast<std::uint16_t>(ch - 'A' + 10);
                    else return false;
                    val = static_cast<std::uint16_t>((val << 4) | d);
                }
                dst[count++] = val;
                if (is_last) return true;
                pos = colon + 1;
            }
        };
        std::array<std::uint16_t, 8> full{};
        auto dbl = host.find("::");
        if (dbl == std::string_view::npos) {
            std::size_t n = 0;
            if (!parse_side(host, true, full, n) || n != 8) return false;
        } else {
            if (host.find("::", dbl + 2) != std::string_view::npos) return false;
            std::array<std::uint16_t, 8> left{}, right{};
            std::size_t ln = 0, rn = 0;
            if (!parse_side(host.substr(0, dbl), false, left, ln)) return false;
            if (!parse_side(host.substr(dbl + 2), true, right, rn)) return false;
            if (ln + rn >= 8) return false;
            for (std::size_t i = 0; i < ln; ++i) full[i] = left[i];
            for (std::size_t i = 0; i < rn; ++i) full[8 - rn + i] = right[i];
        }
        for (std::size_t i = 0; i < 7; ++i) {
            if (full[i] != 0) return false;
        }
        return full[7] == 1;
    }
}
