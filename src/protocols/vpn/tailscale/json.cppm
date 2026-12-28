export module tailscale.json;
import std;
import containers.inplace_vector;
import glaze;

export namespace tailscale::json {
    using Raw = glaze::raw_json_view;
    using Fields = containers::inplace_vector<std::pair<std::string_view, Raw>, 64>;

    struct Options : glaze::opts {
        bool validate_trailing_whitespace = true;
        bool validate_skipped = true;
    };
    inline constexpr auto options = [] {
        Options value{};
        value.null_terminated = false;
        value.error_on_unknown_keys = true;
        return value;
    }();

    auto trim(std::string_view text) noexcept -> std::string_view {
        auto space = [](char c) { return c == ' ' || c == '\r' || c == '\n' || c == '\t'; };
        while (!text.empty() && space(text.front())) text.remove_prefix(1);
        while (!text.empty() && space(text.back())) text.remove_suffix(1);
        return text;
    }

    inline constexpr auto extensible_options = [] {
        auto value = options;
        value.error_on_unknown_keys = false;
        return value;
    }();

    // All node lists share a bounded raw decoder. Each caller still applies
    // its own smaller limit before converting the borrowed slices.
    using Items = containers::inplace_vector<Raw, 64>;
    auto read_items(Items& items, std::string_view input, std::size_t limit) -> bool {
        return !glaze::read<options>(items, input) && items.size() <= limit;
    }

    // Only called on complete JSON values already validated by the enclosing reader.
    auto empty_array(std::string_view input) noexcept -> bool {
        auto text = trim(input);
        return text.size() >= 2 && text.front() == '[' && text.back() == ']' &&
               trim(text.substr(1, text.size() - 2)).empty();
    }

    template<class T>
    auto read(T& value, std::string_view json) -> bool {
        return !glaze::read<options>(value, json);
    }

    auto bind_fields(std::span<std::pair<std::string_view, Raw> const> fields, std::span<std::string_view const> keys, std::span<Raw* const> members) -> bool {
        for (auto const& [key, raw] : fields) {
            auto it = std::ranges::find(keys, key);
            if (it == keys.end()) return false;
            *members[it - keys.begin()] = raw;
        }
        return true;
    }

    template<class T>
    auto bind(T& value, std::span<std::pair<std::string_view, Raw> const> fields) -> bool {
        std::array<Raw*, glaze::reflect<T>::size> members;
        std::size_t i = 0;
        glaze::for_each_field(value, [&](Raw& raw) { members[i++] = &raw; });
        return bind_fields(fields, glaze::reflect<T>::keys, members);
    }
}
