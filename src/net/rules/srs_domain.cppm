// SRS stream reader, succinct domain/AdGuard trie decoders & BSSID normalizer.
export module rules.srs_domain;
import std;
import rules;
import rules.regex;

export namespace rules::srs_detail {
    struct Reader {
        std::span<std::uint8_t const> input;
        std::size_t offset = 0, nodes = 0;
        bool ip_cidr_match_source = false;
        bool lenient = false;

        auto byte() -> std::optional<std::uint8_t> {
            if (offset == input.size()) return {};
            return input[offset++];
        }
        auto varint() -> std::optional<std::uint64_t> {
            std::uint64_t value = 0;
            for (unsigned shift = 0; shift < 70; shift += 7) {
                auto b = byte();
                if (!b || (shift == 63 && *b > 1)) return {};
                value |= std::uint64_t(*b & 127) << shift;
                if (!(*b & 128)) {
                    if (shift && !*b) return {};
                    return value;
                }
            }
            return {};
        }
        auto string(std::size_t limit) -> std::optional<std::string> {
            auto length = varint();
            if (!length || *length > limit || *length > input.size() - offset) return {};
            std::string value(reinterpret_cast<char const*>(input.data() + offset), static_cast<std::size_t>(*length));
            offset += static_cast<std::size_t>(*length);
            return value;
        }
        auto take_node(std::size_t n = 1) -> bool {
            if (n > max_rules - nodes) return false;
            nodes += n;
            return true;
        }
    };

    inline auto failure(std::string message) -> std::unexpected<Error> {
        return std::unexpected(Error{ErrorCode::schema, std::move(message)});
    }

    inline auto normalize_bssid(std::string_view raw) -> std::optional<std::string> {
        while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t' || raw.front() == '\r' || raw.front() == '\n'))
            raw.remove_prefix(1);
        while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t' || raw.back() == '\r' || raw.back() == '\n'))
            raw.remove_suffix(1);
        auto hex_val = [](char c) noexcept -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        std::array<std::uint8_t, 6> mac{};
        if (raw.size() == 17) {
            char sep = raw[2];
            if (sep != ':' && sep != '-') return {};
            for (std::size_t i = 0; i < 6; ++i) {
                if (i < 5 && raw[i * 3 + 2] != sep) return {};
                int hi = hex_val(raw[i * 3]), lo = hex_val(raw[i * 3 + 1]);
                if (hi < 0 || lo < 0) return {};
                mac[i] = static_cast<std::uint8_t>((hi << 4) | lo);
            }
        } else if (raw.size() == 12) {
            for (std::size_t i = 0; i < 6; ++i) {
                int hi = hex_val(raw[i * 2]), lo = hex_val(raw[i * 2 + 1]);
                if (hi < 0 || lo < 0) return {};
                mac[i] = static_cast<std::uint8_t>((hi << 4) | lo);
            }
        } else return {};
        return std::format("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }

    inline auto adguard_parts_to_rule(std::string key, bool is_suffix, bool has_start, bool has_end, bool lenient)
        -> std::expected<std::optional<Rule>, Error> {
        for (auto& c : key) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
        if (key.empty()) {
            if (lenient) return std::optional<Rule>{};
            return failure("empty AdGuard domain rule");
        }
        auto make_sub = [](std::string bare) -> Rule {
            return Rule{"and", {}, {Rule{"domain-suffix", bare, {}}, Rule{"not", {}, {Rule{"domain", std::move(bare), {}}}}}};
        };
        bool has_star = key.contains('*');
        if (!has_star && is_suffix && has_end) {
            if (key.starts_with('.')) {
                auto bare = key.substr(1);
                if (valid_domain(bare)) return std::optional<Rule>{make_sub(std::move(bare))};
            } else if (valid_domain(key)) {
                return std::optional<Rule>{Rule{"domain-suffix", std::move(key), {}}};
            }
        } else if (!has_star && has_start && has_end) {
            if (valid_domain(key)) return std::optional<Rule>{Rule{"domain", std::move(key), {}}};
        } else if (!has_star && !is_suffix && !has_start && !has_end) {
            bool valid_kw = key.size() <= 253 && std::ranges::all_of(key, [](char c) {
                return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
            });
            if (valid_kw) return std::optional<Rule>{Rule{"domain-keyword", std::move(key), {}}};
        } else if ((is_suffix || has_start) && has_end && key.starts_with("*.") &&
                   !std::string_view(key).substr(2).contains('*')) {
            auto bare = key.substr(2);
            if (valid_domain(bare)) return std::optional<Rule>{make_sub(std::move(bare))};
        }
        std::string pattern;
        if (is_suffix) pattern.append("(^|\\.)");
        else if (has_start) pattern.push_back('^');
        for (char c : key) {
            auto u = static_cast<unsigned char>(c);
            if (c == '*') pattern.append(".*");
            else if (std::string_view(R"(\.^$|?+()[]{}-)").contains(c)) { pattern.push_back('\\'); pattern.push_back(c); }
            else if (u >= 0x21 && u <= 0x7e) pattern.push_back(c);
            else {
                if (lenient) return std::optional<Rule>{};
                return failure("unsupported AdGuard domain character");
            }
        }
        if (has_end) pattern.push_back('$');
        if (pattern.size() > 255 || !BoundedRegex::compile(pattern)) {
            if (lenient) return std::optional<Rule>{};
            return failure("unsupported AdGuard domain pattern");
        }
        return std::optional<Rule>{Rule{"domain-regex", std::move(pattern), {}}};
    }

    inline auto convert_adguard_domain_line(std::string_view raw, bool lenient)
        -> std::expected<std::optional<Rule>, Error> {
        bool is_suffix = false, has_start = false, has_end = false;
        if (raw.starts_with("||")) { raw.remove_prefix(2); is_suffix = true; }
        else if (raw.starts_with('|')) { raw.remove_prefix(1); has_start = true; }
        if (raw.ends_with('^')) { raw.remove_suffix(1); has_end = true; }
        if (!has_end && raw.ends_with('.')) raw.remove_suffix(1);
        return adguard_parts_to_rule(std::string(raw), is_suffix, has_start, has_end, lenient);
    }

    // Words are big-endian on the wire, with bit zero at the low end of each word.
    struct Bitmap {
        std::span<std::uint8_t const> bytes;
        auto size() const noexcept -> std::size_t { return bytes.size() * 8; }
        auto test(std::size_t bit) const noexcept -> bool {
            return bit < size() && (bytes[(bit / 8) ^ 7u] & (1u << (bit % 8))) != 0;
        }
        auto any_from(std::size_t bit) const noexcept -> bool {
            while (bit < size() && bit % 64) {
                if (test(bit++)) return true;
            }
            return bit < size() && std::ranges::any_of(bytes.subspan(bit / 8), [](auto b) { return b != 0; });
        }
        auto count() const noexcept -> std::size_t {
            std::size_t result = 0;
            for (std::size_t i = 0; i < bytes.size(); i += 8) {
                std::uint64_t word;
                std::memcpy(&word, bytes.data() + i, sizeof(word));
                result += std::popcount(word);
            }
            return result;
        }
    };

    // A zero adds one edge and a one ends a node. Edge i leads to node i+1,
    // so only parent indices need storage. Emit leaves in wire order.
    template<class Emit>
    auto decode_succinct_trie(Reader& reader, std::vector<Rule>& group, Emit emit) -> std::expected<void, Error> {
        auto version = reader.byte();
        if (!version || *version != 0) return failure("unsupported SRS domain set version");
        auto words = [&]() -> std::expected<Bitmap, Error> {
            auto count = reader.varint();
            if (!count || *count > (reader.input.size() - reader.offset) / 8)
                return failure("truncated SRS domain bitmap");
            auto bytes = reader.input.subspan(reader.offset, static_cast<std::size_t>(*count) * 8);
            reader.offset += bytes.size();
            return Bitmap{bytes};
        };
        auto leaves = words();
        if (!leaves) return std::unexpected(std::move(leaves.error()));
        auto bitmap = words();
        if (!bitmap) return std::unexpected(std::move(bitmap.error()));
        auto count = reader.varint();
        constexpr std::size_t max_trie_labels = max_rules * 4u;
        static_assert(max_trie_labels < std::numeric_limits<std::uint32_t>::max());
        if (!count || !*count || *count > reader.input.size() - reader.offset || *count > max_trie_labels)
            return failure("invalid SRS domain labels");
        auto labels = reader.input.subspan(reader.offset, static_cast<std::size_t>(*count));
        reader.offset += labels.size();
        auto const bits = 2 * labels.size() + 1;
        if (bitmap->size() < bits || !bitmap->test(bits - 1) || bitmap->any_from(bits))
            return failure("invalid SRS domain bitmap");
        if (leaves->test(0) || leaves->any_from(labels.size() + 1)) return failure("invalid SRS domain leaves");
        auto const leaf_count = leaves->count();
        if (!leaf_count) return failure("SRS domain set has no leaves");
        if (reader.nodes >= max_rules || leaf_count > max_rules - reader.nodes)
            return std::unexpected(Error{ErrorCode::limit, "SRS rule count exceeds limit"});

        std::vector<std::uint32_t> parents;
        parents.reserve(labels.size() + 1);
        parents.push_back(0);
        std::array<std::uint32_t, 256> last_parent{};
        std::size_t pos = 0, edge = 0, depth = 0, level_end = 1, total_bytes = 0;
        constexpr std::size_t max_leaf_bytes = 64u * 1024u * 1024u;
        if (group.empty()) group.reserve(leaf_count);
        for (std::size_t node = 0; node < parents.size(); ++node) {
            if (node == level_end) {
                level_end = parents.size();
                ++depth;
            }
            auto const first = edge;
            while (pos < bits && !bitmap->test(pos)) {
                if (edge == labels.size() || depth >= 255) return failure("invalid SRS domain trie topology");
                auto label = labels[edge++];
                auto const owner = static_cast<std::uint32_t>(node);
                if (last_parent[label] == owner + 1) return failure("duplicate SRS domain edge");
                last_parent[label] = owner + 1;
                parents.push_back(owner);
                ++pos;
            }
            if (pos == bits) return failure("unterminated SRS domain node");
            ++pos;
            if (!leaves->test(node)) continue;
            total_bytes += depth;
            if (total_bytes > max_leaf_bytes)
                return std::unexpected(Error{ErrorCode::limit, "SRS domain trie exceeds memory limit"});
            std::string name;
            name.resize_and_overwrite(depth, [&](char* dest, std::size_t) noexcept {
                std::size_t written = 0;
                for (auto cur = node; cur; cur = parents[cur])
                    dest[written++] = static_cast<char>(labels[cur - 1]);
                return written;
            });
            if (auto ok = emit(std::move(name), edge != first); !ok) return ok;
        }
        if (edge != labels.size() || pos != bits) return failure("unreachable SRS domain edges");
        return {};
    }

    inline auto read_domain_set(Reader& reader, std::vector<Rule>& group) -> std::expected<void, Error> {
        return decode_succinct_trie(reader, group, [&](std::string name, bool has_children) -> std::expected<void, Error> {
            bool root = name.front() == '\n', subdomains = name.front() == '\r';
            if (root || subdomains) {
                if (has_children) return failure("nonterminal SRS suffix marker");
                name.erase(0, 1);
                if (subdomains) {
                    if (name.empty() || name.front() != '.') return failure("invalid SRS subdomain suffix");
                    name.erase(0, 1);
                }
            }
            if (reader.lenient) {
                for (auto& c : name) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
                if (!valid_domain(name)) return {};
            } else {
                if (!valid_domain(name) || std::ranges::any_of(name, [](char c) { return c >= 'A' && c <= 'Z'; }))
                    return failure("unsupported SRS domain name or uppercase condition");
            }
            if (!reader.take_node()) return std::unexpected(Error{ErrorCode::limit, "SRS rule count exceeds limit"});
            if (subdomains) {
                // A leading-dot suffix excludes the apex. Nexus suffix includes it.
                if (!reader.take_node(3))
                    return std::unexpected(Error{ErrorCode::limit, "SRS rule count exceeds limit"});
                Rule prefix{"and", {}, {}};
                prefix.children.reserve(2);
                prefix.children.push_back({"domain-suffix", name, {}});
                Rule negated{"not", {}, {}};
                negated.children.push_back({"domain", std::move(name), {}});
                prefix.children.push_back(std::move(negated));
                group.push_back(std::move(prefix));
            } else {
                group.push_back({root ? "domain-suffix" : "domain", std::move(name), {}});
            }
            return {};
        });
    }

    inline auto read_adguard_domain_set(Reader& reader, std::vector<Rule>& group) -> std::expected<void, Error> {
        auto initial_size = group.size();
        auto parsed = decode_succinct_trie(reader, group, [&](std::string key, bool) -> std::expected<void, Error> {
            bool is_suffix = false, has_start = false, has_end = false;
            if (key.front() == '\n') { is_suffix = true; key.erase(0, 1); }
            else if (key.front() == '\r') { key.erase(0, 1); }
            else { has_start = true; }
            if (!key.empty() && key.back() == '\b') key.pop_back();
            else has_end = true;
            auto converted = adguard_parts_to_rule(std::move(key), is_suffix, has_start, has_end, reader.lenient);
            if (!converted) return std::unexpected(std::move(converted.error()));
            if (!*converted) return {};
            std::size_t cost = (*converted)->type == "and" ? 4u : 1u;
            if (!reader.take_node(cost)) return std::unexpected(Error{ErrorCode::limit, "SRS rule count exceeds limit"});
            group.push_back(std::move(**converted));
            return {};
        });
        if (!parsed) return parsed;
        if (group.size() == initial_size && !reader.lenient)
            return failure("SRS AdGuard domain set has no usable rules");
        return {};
    }
}
