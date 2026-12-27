export module tailscale.control_json;
import std;
import containers.inplace_vector;
import glaze;
import tailscale.control_messages;

export namespace tailscale::control_json {
    namespace cm = control_messages;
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

    auto field(Raw const& raw) noexcept -> cm::JsonField {
        auto value = trim(raw.str);
        return {value.empty() ? cm::Presence::missing : value == "null" ? cm::Presence::null_value : cm::Presence::value, value};
    }

    template<class T>
    auto read(T& value, std::string_view json) -> bool {
        return !glaze::read<options>(value, json);
    }

    // Retain the raw slices from duplicate detection. A second parse of the
    // same object could hide earlier security fields under a repeated key.
    auto read_unique(Fields& fields, std::string_view json) -> std::expected<void, cm::Failure> {
        if (!trim(json).starts_with('{') || !read(fields, json))
            return std::unexpected(cm::Failure{cm::Error::json});
        for (std::size_t i = 0; i < fields.size(); ++i) {
            if (fields[i].first.contains('\\')) return std::unexpected(cm::Failure{cm::Error::schema});
            for (std::size_t j = 0; j < i; ++j) {
                if (fields[i].first == fields[j].first) return std::unexpected(cm::Failure{cm::Error::duplicate});
            }
        }
        return {};
    }

    auto bind_fields(Fields const& fields, std::span<std::string_view const> keys, std::span<Raw* const> members) -> bool {
        for (auto const& [key, raw] : fields) {
            auto it = std::ranges::find(keys, key);
            if (it == keys.end()) return false;
            *members[it - keys.begin()] = raw;
        }
        return true;
    }

    template<class T>
    auto read_object(T& value, std::string_view json, cm::Error unknown = cm::Error::schema)
        -> std::expected<void, cm::Failure> {
        Fields fields;
        if (auto parsed = read_unique(fields, json); !parsed) return parsed;
        std::array<Raw*, glaze::reflect<T>::size> members;
        std::size_t i = 0;
        glaze::for_each_field(value, [&](Raw& raw) { members[i++] = &raw; });
        if (!bind_fields(fields, glaze::reflect<T>::keys, members)) return std::unexpected(cm::Failure{unknown});
        return {};
    }
}
