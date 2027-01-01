module;
#include "../../../../include/nexus/protocol_services.h"
export module cli.svc_json;
import std;
import glaze;
import utility;

namespace cli::service_json {
    struct JsonOptions : glaze::opts {
        bool validate_trailing_whitespace = true;
        bool validate_skipped = true;
    };

    constexpr auto options = [] {
        JsonOptions value{};
        value.null_terminated = false;
        return value;
    }();

    auto valid(nx_option_text text) noexcept -> bool {
        return text.data && text.size <= PTRDIFF_MAX &&
               text.size <= UINTPTR_MAX - reinterpret_cast<std::uintptr_t>(text.data);
    }

    auto integer(std::string_view value, auto& output) noexcept -> bool {
        auto end = value.data() + value.size();
        auto [next, error] = std::from_chars(value.data(), end, output);
        return error == std::errc{} && next == end;
    }

    // Keep unescaped values in the validated input. Only JSON escapes need
    // scratch storage, which can hold a key even if another field fails.
    struct Scalar {
        std::string_view name;
        std::string decoded;
        std::int64_t number{};
        std::uint64_t unsigned_number{};

        ~Scalar() {
            if (decoded.empty()) return;
            // Unescaping can leave part of a chunk past the shortened value.
            decoded.resize_and_overwrite(decoded.capacity(), [](char* data, std::size_t size) noexcept {
                utility::secure_zero(data, size);
                return 0;
            });
        }

        auto parse(this Scalar& self, nx_service_scalar const& field, std::string_view& value) -> bool {
            switch (field.kind) {
            case NX_OPTION_BOOL:
                if (value != "true" && value != "false") return false;
                self.number = value == "true";
                return true;
            case NX_OPTION_INT:
                return integer(value, self.number);
            case NX_OPTION_UINT:
                return integer(value, self.unsigned_number);
            case NX_OPTION_STRING: {
                if (value.size() < 2 || value.front() != '"' || value.back() != '"') return false;
                auto bytes = value.substr(1, value.size() - 2);
                auto room = nx_buffer_tailroom(&field.text);
                if (bytes.contains('\\')) {
                    // A six-byte Unicode escape produces at least one byte.
                    if ((bytes.size() - 1) / 6 >= room || glaze::read<options>(self.decoded, value)) return false;
                    bytes = self.decoded;
                }
                if (bytes.size() > room) return false;
                value = bytes;
                return true;
            }
            default:
                return false;
            }
        }
    };

    // Glaze supplies decoded names and validates every raw value. The map
    // retains just the requested fields and one reusable slot for extras.
    class Projection {
        using Item = std::pair<Scalar, glaze::raw_json_view>;
        std::array<Item, 4> local_{};
        std::unique_ptr<Item[]> overflow_;
        std::span<Item> members_;
        glaze::raw_json_view ignored_;
        bool duplicate_{};
    public:
        using key_type = std::string;
        using mapped_type = glaze::raw_json_view;
        using value_type = Item;

        explicit Projection(std::size_t count)
            : overflow_(count > local_.size() ? std::make_unique<Item[]>(count) : nullptr),
              members_(overflow_ ? overflow_.get() : local_.data(), count) {}

        auto begin(this Projection& self) noexcept { return self.members_.begin(); }
        auto end(this Projection& self) noexcept { return self.members_.end(); }
        auto operator[](this Projection& self, std::string_view key) noexcept -> mapped_type& {
            for (auto& [slot, raw] : self.members_) {
                if (slot.name != key) continue;
                if (!raw.str.empty()) self.duplicate_ = true;
                return raw;
            }
            return self.ignored_;
        }

        auto read(this Projection& self, std::string_view doc, std::span<nx_service_scalar> fields,
                  bool reject_unknown) -> bool {
            for (std::size_t i = 0; i < fields.size(); ++i) {
                auto const& field = fields[i];
                if (!valid(field.name)) return false;
                if (field.kind == NX_OPTION_STRING) {
                    if (!nx_buffer_valid(&field.text)) return false;
                    // Unescaped strings borrow the input until publication.
                    // An output must not overwrite a later value or its buffer descriptor.
                    auto start = reinterpret_cast<std::uintptr_t>(nx_buffer_data(&field.text)) + field.text.length;
                    auto end = start + nx_buffer_tailroom(&field.text);
                    auto overlaps = [&](void const* data, std::size_t size) {
                        auto base = reinterpret_cast<std::uintptr_t>(data);
                        return start < base + size && base < end;
                    };
                    if (start != end && (overlaps(doc.data(), doc.size()) ||
                                         overlaps(fields.data(), fields.size_bytes()))) return false;
                } else if (field.kind != NX_OPTION_BOOL && field.kind != NX_OPTION_INT &&
                           field.kind != NX_OPTION_UINT) return false;
                std::string_view name(field.name.data, field.name.size);
                for (auto const& previous : self.members_.first(i))
                    if (previous.first.name == name) return false;
                self.members_[i].first.name = name;
            }
            if (glaze::read<options>(self, doc) || self.duplicate_ ||
                (reject_unknown && !self.ignored_.str.empty())) return false;

            // No partial credential or scalar is published on a late error.
            for (std::size_t i = 0; i < fields.size(); ++i) {
                auto& [slot, raw] = self.members_[i];
                if (!raw.str.empty() && !slot.parse(fields[i], raw.str)) return false;
            }
            for (std::size_t i = 0; i < fields.size(); ++i) {
                auto const& [slot, raw] = self.members_[i];
                auto& field = fields[i];
                // A decoded empty string still points into the input.
                field.present = raw.str.data() != nullptr;
                if (!field.present) continue;
                if (field.kind == NX_OPTION_STRING) {
                    auto* out = nx_buffer_append(&field.text, raw.str.size());
                    if (!out) return false;
                    std::memcpy(out, raw.str.data(), raw.str.size());
                } else if (field.kind == NX_OPTION_UINT) field.unsigned_number = slot.unsigned_number;
                else field.number = slot.number;
            }
            return true;
        }
    };

    auto project(nx_option_text doc, nx_service_scalar* fields, std::size_t count, bool reject_unknown) noexcept -> int {
        if (!valid(doc) || !fields || !count || count > PTRDIFF_MAX / sizeof(*fields) ||
            count > (UINTPTR_MAX - reinterpret_cast<std::uintptr_t>(fields)) / sizeof(*fields)) return -1;
        try {
            Projection object(count);
            return object.read({doc.data, doc.size}, {fields, count}, reject_unknown) ? 0 : -1;
        } catch (...) {
            return -1;
        }
    }
}

export namespace cli::service_json {
    auto json_fields(nx_option_text doc, nx_service_scalar* fields, std::size_t count) noexcept -> int {
        return project(doc, fields, count, false);
    }

    auto strict_json_fields(nx_option_text doc, nx_service_scalar* fields, std::size_t count) noexcept -> int {
        return project(doc, fields, count, true);
    }
}
