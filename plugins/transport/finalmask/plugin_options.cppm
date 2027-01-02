module;
#include <nexus/protocol_keyed.h>
export module plugin.finalmask.options;
import std;

export namespace nexus::finalmask {
    struct Range {
        std::uint32_t from = 0, to = 0;
        auto operator==(Range const&) const -> bool = default;
    };

    inline auto view(nx_option_text value) noexcept -> std::string_view {
        return value.data ? std::string_view(value.data, value.size) : std::string_view{};
    }

    inline auto string(nx_option_value const& value) noexcept -> std::optional<std::string_view> {
        if (value.kind != NX_OPTION_STRING || !value.text.data || value.tag.data) return {};
        return view(value.text);
    }

    inline auto integer(nx_option_value const& value, std::uint32_t max) noexcept -> std::optional<std::uint32_t> {
        if (value.tag.data) return {};
        if (value.kind == NX_OPTION_UINT && value.u64 <= max) return static_cast<std::uint32_t>(value.u64);
        if (value.kind == NX_OPTION_INT && value.i64 >= 0 && static_cast<std::uint64_t>(value.i64) <= max)
            return static_cast<std::uint32_t>(value.i64);
        return {};
    }

    inline auto range(std::string_view value, std::uint32_t maximum) noexcept -> std::optional<Range> {
        auto parse = [maximum](std::string_view input) -> std::optional<std::uint32_t> {
            if (input.empty()) return {};
            std::uint32_t number = 0;
            auto [end, error] = std::from_chars(input.data(), input.data() + input.size(), number);
            if (error != std::errc{} || end != input.data() + input.size() || number > maximum) return {};
            return number;
        };
        auto dash = value.find('-');
        auto low = parse(value.substr(0, dash));
        if (!low) return {};
        auto high = dash == value.npos ? low : parse(value.substr(dash + 1));
        if (!high || *high < *low) return {};
        return Range{*low, *high};
    }

    inline auto random_u32(nx_key_services_v1 const& crypto) noexcept -> std::uint32_t {
        std::array<std::uint8_t, 4> bytes{};
        if (crypto.host->secure_random(bytes.data(), bytes.size())) return 0;
        return (std::uint32_t{bytes[0]} << 24) | (std::uint32_t{bytes[1]} << 16) |
               (std::uint32_t{bytes[2]} << 8) | std::uint32_t{bytes[3]};
    }

    inline auto random_in_range(nx_key_services_v1 const& crypto, Range value) noexcept -> std::uint32_t {
        if (value.to <= value.from) return value.from;
        auto width = static_cast<std::uint64_t>(value.to - value.from) + 1;
        return value.from + static_cast<std::uint32_t>(random_u32(crypto) % width);
    }
}
