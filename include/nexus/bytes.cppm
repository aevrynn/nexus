export module plugin.sdk.bytes;
import std;

export namespace nexus::bytes {
    // Value types can outlive a worker. Their destructors must also work
    // during failed setup, without a borrowed host service table.
    inline auto cleanse(std::span<std::uint8_t> bytes) noexcept -> void {
        volatile std::uint8_t* p = bytes.data();
        for (auto n = bytes.size(); n; --n) *p++ = 0;
    }

    // The span must remain valid until this guard is destroyed.
    struct Wipe {
        std::span<std::uint8_t> bytes;
        ~Wipe() { cleanse(bytes); }
    };

    // Require exactly two hexadecimal digits per byte. Erase partial output
    // on failure. Input and output are disjoint.
    [[nodiscard]] inline auto decode_hex_exact(std::string_view input, std::span<std::uint8_t> output)
        noexcept -> bool {
        if (input.size() % 2 || input.size() / 2 != output.size()) return false;
        for (std::size_t i = 0; i < output.size(); ++i) {
            auto const* first = input.data() + 2 * i;
            auto const* last = first + 2;
            auto [end, error] = std::from_chars(first, last, output[i], 16);
            if (error != std::errc{} || end != last) {
                cleanse(output.first(i + 1));
                return false;
            }
        }
        return true;
    }

    inline constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    [[nodiscard]] inline auto encode_base64(std::span<std::uint8_t const> input) -> std::string {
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

    enum class TailBits { require_zero, ignore };
}

namespace nexus::bytes::detail {
    [[nodiscard]] inline auto decode(std::string_view input, bool whitespace, TailBits tail, auto emit) -> bool {
        // PEM can contain private keys. Avoid a lookup table indexed by
        // secret bytes. Use 1..64 so an invalid digit maps to zero.
        auto digit = [](unsigned c) noexcept {
            auto range = [c](unsigned first, unsigned count, unsigned base) {
                auto i = c - first;
                return (i < count) * (base + i);
            };
            return range('A', 26, 1) + range('a', 26, 27) + range('0', 10, 53) +
                   (c == '+') * 63u + (c == '/') * 64u;
        };
        std::uint32_t value{};
        unsigned bits{}, padding{};
        for (unsigned char c : input) {
            if (whitespace && (c == ' ' || c == '\r' || c == '\n' || c == '\t')) continue;
            if (c == '=' && padding < 2) { ++padding; continue; }
            auto code = digit(c);
            if (padding || !code) return false;
            value = (value << 6) | (code - 1);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                if (!emit(static_cast<std::uint8_t>(value >> bits))) return false;
            }
        }
        return bits != 6 && (!padding || padding * 2 == bits) &&
               (tail == TailBits::ignore || !(value & ((1u << bits) - 1)));
    }
}

export namespace nexus::bytes {
    // Require canonical padded Base64 filling the entire output. Erase
    // partial output on failure. Input and output must be disjoint.
    [[nodiscard]] inline auto decode_base64_exact(std::string_view input, std::span<std::uint8_t> output)
        noexcept -> bool {
        if (input.empty() || input.size() % 4) return false;
        std::size_t count = 0;
        auto emit = [&](std::uint8_t byte) noexcept {
            if (count == output.size()) return false;
            output[count++] = byte;
            return true;
        };
        if (detail::decode(input, false, TailBits::require_zero, emit) && count == output.size()) return true;
        cleanse(output.first(count));
        return false;
    }

    // Standard alphabet, optional padding, ASCII whitespace between digits.
    // Some PEM readers also accept nonzero unused bits in the last digit.
    [[nodiscard]] inline auto decode_base64_pem(std::string_view input, TailBits tail = TailBits::require_zero)
        -> std::optional<std::vector<std::uint8_t>> {
        std::vector<std::uint8_t> result;
        // Avoid reallocating and leaving partial key material behind.
        result.reserve(input.size() / 4 * 3 + 2);
        auto emit = [&](std::uint8_t byte) {
            result.push_back(byte);
            return true;
        };
        if (!detail::decode(input, true, tail, emit) || result.empty()) {
            cleanse(result);
            return std::nullopt;
        }
        return result;
    }
}
