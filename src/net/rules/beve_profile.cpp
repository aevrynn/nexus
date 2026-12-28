module rules;
import std;

namespace rules {
    namespace {
        // Check shape and duplicate keys before Glaze allocates the rule tree.
        constexpr std::uint8_t object_tag = 3;
        constexpr std::uint8_t array_tag = 5;
        constexpr std::uint8_t string_tag = 2;

        class ProfileReader {
            std::string_view input_;
            std::size_t offset_ = 0;
            std::size_t remaining_ = max_rules;

            auto byte() -> std::uint8_t {
                return static_cast<std::uint8_t>(input_[offset_++]);
            }

            auto tag(std::uint8_t expected) -> bool {
                return offset_ < input_.size() && byte() == expected;
            }

            auto count(std::uint64_t& value) -> bool {
                if (offset_ == input_.size()) return false;
                auto width = std::size_t{1} << (static_cast<std::uint8_t>(input_[offset_]) & 3U);
                if (width > input_.size() - offset_) return false;
                std::uint64_t packed = 0;
                for (std::size_t i = 0; i < width; ++i) packed |= std::uint64_t(byte()) << (8 * i);
                value = packed >> 2;
                return true;
            }

            auto raw_string(std::string_view& value, std::uint64_t max_len) -> bool {
                std::uint64_t length = 0;
                if (!count(length) || length > max_len || length > input_.size() - offset_) return false;
                value = input_.substr(offset_, static_cast<std::size_t>(length));
                offset_ += static_cast<std::size_t>(length);
                return true;
            }

            auto string_value() -> bool {
                std::string_view value;
                return tag(string_tag) && raw_string(value, 4095U);
            }

            auto rule(unsigned depth) -> bool {
                std::uint64_t fields = 0;
                if (!tag(object_tag) || !count(fields) || fields != 3) return false;
                unsigned seen = 0;
                for (unsigned i = 0; i < fields; ++i) {
                    std::string_view key;
                    if (!raw_string(key, sizeof("children") - 1)) return false;
                    unsigned bit = key == "type" ? 1U : key == "value" ? 2U : key == "children" ? 4U : 0U;
                    if (bit == 0 || (seen & bit)) return false;
                    if (bit==4 ? !rules(depth+1) : !string_value()) return false;
                    seen |= bit;
                }
                return seen == 7U;
            }

            auto rules(unsigned depth) -> bool {
                std::uint64_t entries = 0;
                if (!tag(array_tag) || !count(entries) || entries > remaining_) return false;
                if (entries && depth > max_rule_depth) return false;
                // Account for all siblings before descending into the first child.
                remaining_ -= static_cast<std::size_t>(entries);
                for (std::uint64_t i = 0; i < entries; ++i) if (!rule(depth)) return false;
                return true;
            }

        public:
            explicit ProfileReader(std::string_view input) : input_(input) {}

            auto valid() -> bool {
                return rules(1) && offset_ == input_.size();
            }
        };
    }

    auto valid_beve_profile(std::string_view payload) -> bool {
        return ProfileReader(payload).valid();
    }
}
