export module plugin.tailscale.control_json;
import std;
import plugin.tailscale.services;
import plugin.tailscale.json;
import plugin.tailscale.control_messages;

export namespace tailscale::control_json {
    namespace cm = control_messages;
    using json::Raw;
    using json::Fields;
    using json::read;
    using json::trim;

    auto field(Raw const& raw) noexcept -> cm::JsonField {
        auto value = trim(raw.str);
        return {value.empty() ? cm::Presence::missing : value == "null" ? cm::Presence::null_value : cm::Presence::value, value};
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

    template<class T>
    auto read_object(T& value, std::string_view json, cm::Error unknown = cm::Error::schema)
        -> std::expected<void, cm::Failure> {
        Fields fields;
        if (auto parsed = read_unique(fields, json); !parsed) return parsed;
        if (!tailscale::json::bind(value, fields)) return std::unexpected(cm::Failure{unknown});
        return {};
    }
}
