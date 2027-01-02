module;
#include <nexus/protocol_quic_application.h>
#include <nexus/protocol_keyed.h>
export module plugin.masque.headers;
import std;
import plugin.masque.address;
import plugin.masque.packet;

export namespace plugin::masque {
    inline constexpr std::string_view ip_base = "/.well-known/masque/ip/";
    inline constexpr std::string_view udp_base = "/.well-known/masque/udp/";
    inline constexpr std::string_view default_path = "/.well-known/masque/ip/*/*/";

    constexpr auto alnum(char c) noexcept -> bool {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    }
    constexpr auto ascii_lower(char c) noexcept -> char {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c;
    }
    constexpr auto token_char(char c) noexcept -> bool {
        return alnum(c) || std::string_view("!#$%&'*+-.^_\x60|~").contains(c);
    }

    [[nodiscard]] inline auto valid_token(std::string_view token) noexcept -> bool {
        if (token.empty() || token.size() > 4096 || token.front() == '=') return false;
        bool padding = false;
        for (char ch : token) {
            if (ch == '=') padding = true;
            else if (padding || (!alnum(ch) && !std::string_view("-._~+/").contains(ch))) return false;
        }
        return true;
    }

    [[nodiscard]] inline auto bearer(std::string_view text) noexcept -> std::string_view {
        if (text.size() < 8 || text[6] != ' ' ||
            !std::ranges::equal(text.substr(0, 6), std::string_view("bearer"), {}, ascii_lower)) return {};
        text.remove_prefix(7);
        while (text.starts_with(' ')) text.remove_prefix(1);
        return valid_token(text) ? text : std::string_view{};
    }

    using Parts = std::pair<std::string_view, std::string_view>;
    [[nodiscard]] inline auto split(std::string_view path, std::string_view base) noexcept -> std::optional<Parts> {
        if (!path.starts_with(base) || path.size() <= base.size() || !path.ends_with('/')) return {};
        path.remove_prefix(base.size());
        path.remove_suffix(1);
        auto slash = path.find('/');
        if (slash == path.npos || !slash || slash + 1 == path.size() || path.find('/', slash + 1) != path.npos)
            return {};
        return Parts{path.substr(0, slash), path.substr(slash + 1)};
    }

    [[nodiscard]] inline auto decode(std::string_view text, std::span<char> out) noexcept -> std::string_view {
        std::size_t size = 0;
        for (std::size_t i = 0; i < text.size(); ++i) {
            auto c = text[i];
            if (c == '%') {
                if (text.size() - i < 3) return {};
                unsigned byte;
                auto last = text.data() + i + 3;
                auto [end, ec] = std::from_chars(last - 2, last, byte, 16);
                if (ec != std::errc{} || end != last) return {};
                c = static_cast<char>(byte);
                i += 2;
            } else if (c == ':' || c == '/') return {};
            if (size == out.size() || static_cast<unsigned char>(c) <= 32 ||
                static_cast<unsigned char>(c) >= 127) return {};
            out[size++] = c;
        }
        return {out.data(), size};
    }

    struct IpTarget {
        std::optional<Prefix> prefix;
        std::optional<std::uint8_t> protocol;
        std::string hostname;
        auto operator==(IpTarget const&) const -> bool = default;
    };

    [[nodiscard]] inline auto valid_name(std::string_view host) noexcept -> bool;

    [[nodiscard]] inline auto ip_target(nx_key_services_v1 const& keys, std::string_view path)
        -> std::optional<IpTarget> {
        auto parts = split(path, ip_base);
        if (!parts) return {};
        IpTarget scope;
        std::array<char, 254> scratch;
        auto target = decode(parts->first, scratch);
        if (target != "*") {
            if (target.empty()) return {};
            auto prefix = parse_address(keys, target);
            if (prefix) {
                if (!prefix->aligned()) return {};
                scope.prefix = *prefix;
            } else {
                if (!valid_name(target)) return {};
                scope.hostname = target;
            }
        }
        auto protocol = decode(parts->second, std::span(scratch).first<3>());
        if (protocol != "*") {
            auto value = number(protocol, 255);
            if (!value) return {};
            scope.protocol = static_cast<std::uint8_t>(*value);
        }
        return scope;
    }

    // Only a resolved IP target can grant a packet scope. The URI grammar
    // also represents DNS names and extension numbers, neither of which
    // should silently widen this permission to a wildcard.
    [[nodiscard]] inline auto ip_scope(nx_key_services_v1 const& keys, std::string_view path)
        -> std::optional<Scope> {
        auto parsed = ip_target(keys, path);
        if (!parsed || !parsed->hostname.empty() ||
            (parsed->protocol && extension(*parsed->protocol))) return {};
        Scope scope{.protocol = parsed->protocol};
        if (parsed->prefix) scope.target = range(*parsed->prefix);
        return scope;
    }

    [[nodiscard]] inline auto valid_name(std::string_view host) noexcept -> bool {
        if (host.ends_with('.')) host.remove_suffix(1);
        if (host.empty() || host.size() > 253 || host.ends_with('.')) return false;
        for (;;) {
            auto dot = host.find('.');
            auto part = host.substr(0, dot);
            if (part.empty() || part.size() > 63 || part.front() == '-' || part.back() == '-' ||
                !std::ranges::all_of(part, [](char c) { return alnum(c) || c == '-'; })) return false;
            if (dot == host.npos) {
                // Noncanonical numeric/hexadecimal spellings must not pass
                // through the name resolver with different family semantics.
                if (part.size() > 2 && part[0] == '0' && ascii_lower(part[1]) == 'x') {
                    return !std::ranges::all_of(part.substr(2), [](char c) {
                        return (c >= '0' && c <= '9') || (ascii_lower(c) >= 'a' && ascii_lower(c) <= 'f');
                    });
                }
                return !std::ranges::all_of(part, [](char c) { return c >= '0' && c <= '9'; });
            }
            host.remove_prefix(dot + 1);
        }
    }

    [[nodiscard]] inline auto udp_target(nx_key_services_v1 const& keys, std::string_view path)
        -> std::optional<nx_destination> {
        auto parts = split(path, udp_base);
        if (!parts || parts->second.size() > 5) return {};
        std::array<char, 255> scratch;
        auto host = decode(parts->first, scratch);
        auto port = number(parts->second, 65535);
        if (host.empty() || !port || !*port) return {};
        nx_destination target{.network = NX_UDP, .port = static_cast<std::uint16_t>(*port)};
        auto family = keys.parse_ip(host.data(), host.size(), target.host);
        if (family == 4 || family == 6) {
            target.family = static_cast<std::uint8_t>(family);
            target.length = static_cast<std::uint8_t>(octets(target.family));
        } else {
            if (!valid_name(host)) return {};
            target.length = static_cast<std::uint8_t>(host.size());
            std::ranges::copy(host, target.host);
        }
        return target;
    }

    [[nodiscard]] inline auto write_udp_path(nx_key_services_v1 const& keys, nx_destination const& target,
                                             std::span<char> output) noexcept -> std::string_view {
        if (target.network != NX_UDP || !target.port || !target.length) return {};
        std::array<char, 46> scratch;
        std::string_view host(reinterpret_cast<char const*>(target.host), target.length);
        if (target.family) {
            if (target.length != octets(target.family)) return {};
            auto length = keys.format_ip(target.family, target.host, scratch.data(), scratch.size());
            if (length <= 0 || static_cast<std::size_t>(length) >= scratch.size()) return {};
            host = std::string_view(scratch.data(), static_cast<std::size_t>(length));
        }
        if (host == "." || host == "..") return {};
        std::array<char, 5> digits;
        auto port = std::to_chars(digits.data(), digits.data() + digits.size(), target.port);
        auto required = udp_base.size() + host.size() + (port.ptr - digits.data()) + 2 + std::ranges::count(host, ':') * 2;
        if (output.size() < static_cast<std::size_t>(required)) return {};
        auto* current = std::ranges::copy(udp_base, output.data()).out;
        for (char ch : host) {
            if (alnum(ch) || std::string_view("-._~").contains(ch)) *current++ = ch;
            else if (ch == ':') {
                *current++ = '%';
                *current++ = '3';
                *current++ = 'A';
            } else return {};
        }
        *current++ = '/';
        current = std::copy(digits.data(), port.ptr, current);
        *current++ = '/';
        return {output.data(), current};
    }

    [[nodiscard]] inline auto capsule_enabled(std::string_view value) noexcept -> bool {
        auto space = [&] {
            while (value.starts_with(' ') || value.starts_with('\t')) value.remove_prefix(1);
        };
        space();
        if (!value.starts_with("?1")) return false;
        value.remove_prefix(2);
        space();
        return value.empty() || value.front() == ';';
    }

    struct Headers {
        std::string_view authority, path, protocol, authorization;
        unsigned status = 0;
        bool capsule = false;
    };

    [[nodiscard]] inline auto parse_headers(std::span<nx_h3_field const> fields, bool response)
        -> std::optional<Headers> {
        enum Seen : unsigned { method = 1, scheme = 2, authority = 4, path = 8, protocol = 16,
                               authorization = 32, capsule = 64, status = 128, body = 256 };
        unsigned seen = 0;
        Headers result;
        for (auto const& field : fields) {
            if (!field.name || !field.name_size || (!field.value && field.value_size)) return {};
            std::string_view key(field.name, field.name_size);
            std::string_view value(field.value ? field.value : "", field.value_size);
            unsigned bit;
            if (key.front() == ':') {
                if (response) {
                    if (key != ":status" || value.size() != 3) return {};
                    auto code = number(value, 999);
                    if (!code || *code == 101) return {};
                    result.status = *code;
                    bit = status;
                } else if (key == ":method" && value == "CONNECT") bit = method;
                else if (key == ":scheme" && value == "https") bit = scheme;
                else if (key == ":authority") { result.authority = value; bit = authority; }
                else if (key == ":path") { result.path = value; bit = path; }
                else if (key == ":protocol") { result.protocol = value; bit = protocol; }
                else return {};
            } else if (key == "transfer-encoding") return {};
            else if (key == "content-type" || key == "content-length") { seen |= body; continue; }
            else if (key == "capsule-protocol") {
                result.capsule = !(seen & capsule) && capsule_enabled(value);
                seen |= capsule;
                continue;
            } else if (!response && key == "proxy-authorization") {
                result.authorization = value;
                bit = authorization;
            } else continue;
            if (seen & bit) return {};
            seen |= bit;
        }
        if (response) {
            if (!(seen & status) || (result.status >= 200 && result.status < 300 &&
                ((seen & body) || (result.status >= 204 && result.status <= 206)))) return {};
        } else {
            constexpr auto required = method | scheme | authority | path | protocol | authorization;
            if ((seen & required) != required || (seen & body) || !result.path.starts_with('/')) return {};
        }
        return result;
    }

    constexpr auto field(std::string_view name, std::string_view value) noexcept -> nx_h3_field {
        return {name.data(), value.data(), name.size(), value.size()};
    }
}
