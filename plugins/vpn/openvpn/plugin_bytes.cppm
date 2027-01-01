module;
#include <nexus/protocol_keyed.h>
export module plugin.openvpn.bytes;
import std;

export namespace ovpn {
    using Bytes = std::vector<std::uint8_t>;
    using Packet = std::span<std::uint8_t const>;
    using Services = nx_key_services_v1;

    [[nodiscard]] constexpr auto after(std::uint64_t start, std::uint64_t delay) noexcept -> std::uint64_t {
        constexpr auto limit = std::numeric_limits<std::uint64_t>::max();
        return delay > limit - start ? limit : start + delay;
    }

    [[nodiscard]] inline auto view(Packet bytes) noexcept -> nx_key_view {
        return {bytes.data(), bytes.size()};
    }

    [[nodiscard]] inline auto bytes(std::string_view s) noexcept -> Packet {
        return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()};
    }

    [[nodiscard]] inline auto text(Packet p) noexcept -> std::string_view {
        return {reinterpret_cast<char const*>(p.data()), p.size()};
    }

    // Secrets in value types can outlive a worker. Keep their destructors
    // independent of any borrowed service table, including failed setup.
    inline auto cleanse(std::span<std::uint8_t> value) noexcept -> void {
        volatile std::uint8_t* p = value.data();
        for (auto n = value.size(); n; --n) *p++ = 0;
    }

    inline auto cleanse(std::string& value) noexcept -> void {
        cleanse({reinterpret_cast<std::uint8_t*>(value.data()), value.size()});
    }

    struct Wipe {
        std::span<std::uint8_t> data;
        ~Wipe() { cleanse(data); }
    };

    [[nodiscard]] inline auto random(Services const& api, std::span<std::uint8_t> target) noexcept -> bool {
        return api.host->secure_random(target.data(), target.size()) == 0;
    }

    [[nodiscard]] inline auto session_id(Services const& api) noexcept -> std::uint64_t {
        std::uint64_t id{};
        if (!random(api, {reinterpret_cast<std::uint8_t*>(&id), sizeof(id)})) return 0;
        return id;
    }

    [[nodiscard]] inline auto equal(Services const& api, Packet a, Packet b) noexcept -> bool {
        return a.size() == b.size() && api.equal(a.data(), b.data(), a.size()) == 1;
    }

    template<std::unsigned_integral T>
    [[nodiscard]] inline auto read_be(Packet from) noexcept -> T {
        T value;
        std::memcpy(&value, from.data(), sizeof(value));
        if constexpr (std::endian::native == std::endian::little) value = std::byteswap(value);
        return value;
    }

    template<std::unsigned_integral T>
    inline auto write_be(std::span<std::uint8_t> dest, T value) noexcept -> void {
        if constexpr (std::endian::native == std::endian::little) value = std::byteswap(value);
        std::memcpy(dest.data(), &value, sizeof(value));
    }

    template<std::unsigned_integral T>
    inline auto append_be(Bytes& out, T value) -> void {
        auto start = out.size();
        out.resize(start + sizeof(T));
        write_be(std::span(out).subspan(start), value);
    }

    [[nodiscard]] inline auto parse_address(Services const& api, std::string_view input)
        -> std::optional<nx_ip_address> {
        nx_ip_address address{};
        auto family = api.parse_ip(input.data(), input.size(), address.bytes);
        if (family != 4 && family != 6) return std::nullopt;
        address.family = static_cast<std::uint8_t>(family);
        return address;
    }

    inline auto append_decimal(std::string& out, std::string_view prefix, std::uint32_t value) -> void {
        char digits[std::numeric_limits<std::uint32_t>::digits10 + 1];
        auto end = std::to_chars(digits, digits + sizeof(digits), value).ptr;
        out.append(prefix).append(digits, static_cast<std::size_t>(end - digits));
    }

    template<std::size_t N>
        requires (N == 4 || N == 16)
    inline auto append_address(std::string& out, std::string_view prefix, Services const& api,
                               std::array<std::uint8_t, N> const& ip) -> void {
        std::array<char, 46> buffer;
        auto n = api.format_ip(N == 4 ? 4 : 6, ip.data(), buffer.data(), buffer.size());
        out += prefix;
        if (n > 0 && std::size_t(n) < buffer.size()) out.append(buffer.data(), std::size_t(n));
    }

    [[nodiscard]] inline auto hex_encode(Packet raw) -> std::string {
        constexpr std::string_view digits = "0123456789abcdef";
        std::string result(raw.size() * 2, '\0');
        for (std::size_t i = 0; i < raw.size(); ++i) {
            result[2*i] = digits[raw[i] >> 4];
            result[2*i + 1] = digits[raw[i] & 15];
        }
        return result;
    }

    inline constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    [[nodiscard]] inline auto encode_base64(Packet input) -> std::string {
        std::string result;
        result.reserve(4 * ((input.size() + 2) / 3));
        std::uint32_t value{};
        unsigned bits{};
        for (auto b : input) {
            value = value << 8 | b;
            bits += 8;
            while (bits >= 6) {
                bits -= 6;
                result += alphabet[(value >> bits) & 63];
            }
        }
        if (bits) result += alphabet[(value << (6 - bits)) & 63];
        while (result.size() % 4) result += '=';
        return result;
    }

    [[nodiscard]] inline auto decode_base64_pem(std::string_view input) -> std::optional<Bytes> {
        static constexpr auto table = [] {
            std::array<std::uint8_t, 256> values{};
            values.fill(255);
            for (std::size_t i = 0; i < alphabet.size(); ++i)
                values[static_cast<unsigned char>(alphabet[i])] = static_cast<std::uint8_t>(i);
            return values;
        }();
        Bytes result;
        result.reserve(input.size() / 4 * 3 + 2);
        std::uint32_t value{};
        unsigned bits{}, padding{};
        for (unsigned char c : input) {
            if (c == ' ' || c == '\r' || c == '\n' || c == '\t') continue;
            if (c == '=' && padding < 2) { ++padding; continue; }
            if (padding || table[c] == 255) { cleanse(result); return std::nullopt; }
            value = (value << 6) | table[c];
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                result.push_back(static_cast<std::uint8_t>(value >> bits));
            }
        }
        if (bits == 6 || (padding && padding * 2 != bits) || (value & ((1u << bits) - 1))) {
            cleanse(result);
            return std::nullopt;
        }
        return result;
    }
}
